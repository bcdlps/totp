package totputil

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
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

type Algorithm string

const (
	AlgorithmSHA1   Algorithm = "SHA1"
	AlgorithmSHA256 Algorithm = "SHA256"
	AlgorithmSHA512 Algorithm = "SHA512"
)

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

func Generate(secret string, t time.Time) (string, error) {
	return generate(secret, t, defaultPeriod, defaultDigits, AlgorithmSHA1)
}

func GenerateWithPeriodAndDigits(secret string, t time.Time, period int64, digits int) (string, error) {
	return generate(secret, t, period, digits, AlgorithmSHA1)
}

func GenerateWithAlgorithm(secret string, t time.Time, period int64, digits int, alg Algorithm) (string, error) {
	return generate(secret, t, period, digits, alg)
}

func Remaining(now time.Time) (int, error) {
	return RemainingWithPeriod(now, defaultPeriod)
}

func RemainingWithPeriod(now time.Time, period int64) (int, error) {
	return remaining(now, period)
}

func remaining(now time.Time, period int64) (int, error) {
	if period <= 0 {
		return 0, errors.New("period must be greater than zero")
	}
	unixTime := now.Unix()
	if unixTime < 0 {
		return 0, errors.New("timestamp cannot be before Unix epoch")
	}
	rem := period - (unixTime % period)
	if rem > math.MaxInt {
		return 0, errors.New("remaining seconds overflow")
	}
	return int(rem), nil
}

func generate(secret string, t time.Time, period int64, digits int, alg Algorithm) (string, error) {
	if period <= 0 {
		return "", errors.New("period must be greater than zero")
	}
	if digits < minDigits || digits > maxDigits {
		return "", fmt.Errorf("digits must be between %d and %d", minDigits, maxDigits)
	}

	hashFunc, minDigestLen, err := algorithmSpec(alg)
	if err != nil {
		return "", err
	}

	unixTime := t.Unix()
	if unixTime < 0 {
		return "", errors.New("timestamp cannot be before Unix epoch")
	}

	cleaned := normalizeSecret(secret)
	if cleaned == "" {
		return "", errors.New("secret cannot be empty")
	}

	key, err := base32.StdEncoding.
		WithPadding(base32.NoPadding).
		DecodeString(cleaned)
	if err != nil {
		return "", errors.New("invalid base32 secret")
	}
	defer clear(key)

	if len(key) == 0 {
		return "", errors.New("secret cannot be empty")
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
		return "", errors.New("invalid HMAC digest length")
	}

	offset := int(digest[len(digest)-1] & 0x0f)
	if offset+4 > len(digest) {
		return "", errors.New("invalid HMAC digest length")
	}

	codeInt := binary.BigEndian.Uint32(digest[offset:offset+4]) & 0x7fffffff
	code := codeInt % modulus

	format := fmt.Sprintf("%%0%dd", digits)
	return fmt.Sprintf(format, code), nil
}

func pow10Uint32(n int) uint32 {
	var res uint64 = 1
	for i := 0; i < n; i++ {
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
