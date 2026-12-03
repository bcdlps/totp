package totputil

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"math"
	"strings"
	"time"
)

const (
	defaultPeriod int64 = 30
	defaultDigits int   = 6
	minDigits     int   = 1
	maxDigits     int   = 9
)

var (
	ErrInvalidPeriod    = errors.New("period must be greater than zero")
	ErrInvalidDigits    = fmt.Errorf("digits must be between %d and %d", minDigits, maxDigits)
	ErrInvalidSkew      = errors.New("skew cannot be negative")
	ErrEmptySecret      = errors.New("secret cannot be empty")
	ErrInvalidSecret    = errors.New("invalid base32 secret")
	ErrBeforeEpoch      = errors.New("timestamp cannot be before Unix epoch")
	ErrInvalidDigestLen = errors.New("invalid HMAC digest length")
	ErrOverflow         = errors.New("value overflow")
)

type Algorithm string

const (
	AlgorithmSHA1   Algorithm = "SHA1"
	AlgorithmSHA256 Algorithm = "SHA256"
	AlgorithmSHA512 Algorithm = "SHA512"
)

type Option func(*config)

type config struct {
	period int64
	digits int
	alg    Algorithm
}

func defaultConfig() config {
	return config{
		period: defaultPeriod,
		digits: defaultDigits,
		alg:    AlgorithmSHA1,
	}
}

func WithPeriod(period int64) Option {
	return func(c *config) {
		c.period = period
	}
}

func WithDigits(digits int) Option {
	return func(c *config) {
		c.digits = digits
	}
}

func WithAlgorithm(alg Algorithm) Option {
	return func(c *config) {
		c.alg = alg
	}
}

func ParseAlgorithm(s string) (Algorithm, error) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "", "SHA1", "SHA-1":
		return AlgorithmSHA1, nil
	case "SHA256", "SHA-256":
		return AlgorithmSHA256, nil
	case "SHA512", "SHA-512":
		return AlgorithmSHA512, nil
	default:
		return "", fmt.Errorf("unsupported algorithm %q (expected SHA1, SHA256, or SHA512)", s)
	}
}

func algorithmSpec(alg Algorithm) (func() hash.Hash, int, error) {
	switch alg {
	case AlgorithmSHA1:
		return sha1.New, sha1.Size, nil
	case AlgorithmSHA256:
		return sha256.New, sha256.Size, nil
	case AlgorithmSHA512:
		return sha512.New, sha512.Size, nil
	default:
		return nil, 0, fmt.Errorf("unsupported algorithm %q", alg)
	}
}

func resolveConfig(opts ...Option) config {
	cfg := defaultConfig()
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return cfg
}

func Generate(secret string, t time.Time, opts ...Option) (string, error) {
	cfg := resolveConfig(opts...)
	return generate(secret, t, cfg.period, cfg.digits, cfg.alg)
}

func GenerateWithPeriodAndDigits(secret string, t time.Time, period int64, digits int) (string, error) {
	return generate(secret, t, period, digits, AlgorithmSHA1)
}

func GenerateWithAlgorithm(secret string, t time.Time, period int64, digits int, alg Algorithm) (string, error) {
	return generate(secret, t, period, digits, alg)
}

func Verify(secret, code string, t time.Time, skew int, opts ...Option) (bool, error) {
	if skew < 0 {
		return false, ErrInvalidSkew
	}

	cfg := resolveConfig(opts...)
	if cfg.period <= 0 {
		return false, ErrInvalidPeriod
	}
	if cfg.digits < minDigits || cfg.digits > maxDigits {
		return false, ErrInvalidDigits
	}

	unixTime := t.Unix()
	if unixTime < 0 {
		return false, ErrBeforeEpoch
	}

	if len(code) != cfg.digits {
		return false, nil
	}

	for offsetSteps := -skew; offsetSteps <= skew; offsetSteps++ {
		steps := int64(offsetSteps)
		if steps < 0 && steps < math.MinInt64/cfg.period {
			continue
		}
		if steps > 0 && steps > math.MaxInt64/cfg.period {
			continue
		}

		delta := steps * cfg.period
		if delta < 0 && unixTime < math.MinInt64-delta {
			continue
		}
		if delta > 0 && unixTime > math.MaxInt64-delta {
			continue
		}

		candidateUnix := unixTime + delta
		if candidateUnix < 0 {
			continue
		}

		candidateTime := time.Unix(candidateUnix, 0).UTC()
		expected, err := generate(secret, candidateTime, cfg.period, cfg.digits, cfg.alg)
		if err != nil {
			return false, err
		}
		if subtle.ConstantTimeCompare([]byte(code), []byte(expected)) == 1 {
			return true, nil
		}
	}

	return false, nil
}

func Remaining(now time.Time) (int, error) {
	return RemainingWithPeriod(now, defaultPeriod)
}

func RemainingWithPeriod(now time.Time, period int64) (int, error) {
	return remaining(now, period)
}

func remaining(now time.Time, period int64) (int, error) {
	if period <= 0 {
		return 0, ErrInvalidPeriod
	}
	unixTime := now.Unix()
	if unixTime < 0 {
		return 0, ErrBeforeEpoch
	}
	rem := period - (unixTime % period)
	if rem > math.MaxInt {
		return 0, ErrOverflow
	}
	return int(rem), nil
}

func generate(secret string, t time.Time, period int64, digits int, alg Algorithm) (string, error) {
	if period <= 0 {
		return "", ErrInvalidPeriod
	}
	if digits < minDigits || digits > maxDigits {
		return "", ErrInvalidDigits
	}

	hashFunc, minDigestLen, err := algorithmSpec(alg)
	if err != nil {
		return "", err
	}

	unixTime := t.Unix()
	if unixTime < 0 {
		return "", ErrBeforeEpoch
	}

	cleaned := normalizeSecret(secret)
	if cleaned == "" {
		return "", ErrEmptySecret
	}

	key, err := base32.StdEncoding.
		WithPadding(base32.NoPadding).
		DecodeString(cleaned)
	if err != nil {
		return "", ErrInvalidSecret
	}
	defer clear(key)

	if len(key) == 0 {
		return "", ErrEmptySecret
	}

	modulus := pow10Uint32(digits)
	counter := uint64(unixTime) / uint64(period)

	var counterBytes [8]byte
	binary.BigEndian.PutUint64(counterBytes[:], counter)

	mac := hmac.New(hashFunc, key)
	_, _ = mac.Write(counterBytes[:])
	digest := mac.Sum(nil)
	defer clear(digest)

	if len(digest) < minDigestLen {
		return "", ErrInvalidDigestLen
	}

	// Dynamic truncation per RFC 4226 / RFC 6238.
	offset := int(digest[len(digest)-1] & 0x0f)
	if offset+4 > len(digest) {
		return "", ErrInvalidDigestLen
	}

	codeInt := binary.BigEndian.Uint32(digest[offset:offset+4]) & 0x7fffffff
	code := codeInt % modulus

	format := fmt.Sprintf("%%0%dd", digits)
	return fmt.Sprintf(format, code), nil
}

func pow10Uint32(n int) uint32 {
	var res uint64 = 1
	for range n {
		res *= 10
	}
	return uint32(res)
}

func normalizeSecret(secret string) string {
	upper := strings.ToUpper(strings.TrimSpace(secret))
	stripped := strings.Map(func(r rune) rune {
		switch r {
		case ' ', '-', '\r', '\n', '\t':
			return -1
		default:
			return r
		}
	}, upper)
	return strings.TrimRight(stripped, "=")
}
