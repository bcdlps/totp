package totputil

import (
	"encoding/base32"
	"errors"
	"testing"
	"time"
)

func TestParseAlgorithm(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    Algorithm
		wantErr bool
	}{
		{name: "empty defaults to SHA1", input: "", want: AlgorithmSHA1},
		{name: "sha1 lowercase", input: "sha1", want: AlgorithmSHA1},
		{name: "sha-1 hyphenated", input: "sha-1", want: AlgorithmSHA1},
		{name: "sha256 with spaces", input: "  SHA256 ", want: AlgorithmSHA256},
		{name: "sha-256 hyphenated", input: "sha-256", want: AlgorithmSHA256},
		{name: "sha512 lowercase", input: "sha512", want: AlgorithmSHA512},
		{name: "sha-512 hyphenated", input: "SHA-512", want: AlgorithmSHA512},
		{name: "unsupported md5", input: "MD5", wantErr: true},
		{name: "unsupported unknown", input: "INVALID", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseAlgorithm(tc.input)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("ParseAlgorithm(%q) expected error, got nil (alg=%q)", tc.input, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseAlgorithm(%q) unexpected error: %v", tc.input, err)
			}
			if got != tc.want {
				t.Fatalf("ParseAlgorithm(%q) = %q, want %q", tc.input, got, tc.want)
			}
		})
	}
}

func TestGenerateAlgorithmsAndNormalization(t *testing.T) {
	// 20 bytes raw secret -> base32 without padding: GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
	rawSecret := []byte("12345678901234567890")
	b32Secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(rawSecret)

	// RFC 6238 test timestamp: 59s -> counter 1 for 30s period, 8-digit SHA1 is 94287082
	ts59 := time.Unix(59, 0).UTC()

	sha1Code, err := GenerateWithAlgorithm(b32Secret, ts59, 30, 8, AlgorithmSHA1)
	if err != nil {
		t.Fatalf("SHA1 generate failed: %v", err)
	}
	if sha1Code != "94287082" {
		t.Fatalf("RFC 6238 SHA1 at 59s = %q, want %q", sha1Code, "94287082")
	}

	sha256Code, err := GenerateWithAlgorithm(b32Secret, ts59, 30, 8, AlgorithmSHA256)
	if err != nil {
		t.Fatalf("SHA256 generate failed: %v", err)
	}
	sha512Code, err := GenerateWithAlgorithm(b32Secret, ts59, 30, 8, AlgorithmSHA512)
	if err != nil {
		t.Fatalf("SHA512 generate failed: %v", err)
	}

	if len(sha1Code) != 8 || len(sha256Code) != 8 || len(sha512Code) != 8 {
		t.Fatalf("expected 8-digit codes, got sha1=%q sha256=%q sha512=%q", sha1Code, sha256Code, sha512Code)
	}
	if sha1Code == sha256Code || sha1Code == sha512Code || sha256Code == sha512Code {
		t.Fatalf("expected distinct codes across algorithms at same timestamp, got sha1=%q sha256=%q sha512=%q", sha1Code, sha256Code, sha512Code)
	}

	// Verify messy formatting (lowercase, hyphens, spaces, padding '=') matches clean secret
	messySecret := "  gezd-gnbv gy3t-qojq\ngezd-gnbv-gy3t-qojq====  "
	messyCode, err := GenerateWithAlgorithm(messySecret, ts59, 30, 8, AlgorithmSHA1)
	if err != nil {
		t.Fatalf("messy secret generate failed: %v", err)
	}
	if messyCode != sha1Code {
		t.Fatalf("normalized secret code = %q, want %q", messyCode, sha1Code)
	}

	// Verify default helpers match explicit SHA1 / 30s / 6-digit call
	defaultCode, err := Generate(b32Secret, ts59)
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}
	explicit6Code, err := GenerateWithAlgorithm(b32Secret, ts59, 30, 6, AlgorithmSHA1)
	if err != nil {
		t.Fatalf("GenerateWithAlgorithm(6) failed: %v", err)
	}
	if defaultCode != explicit6Code || len(defaultCode) != 6 {
		t.Fatalf("Generate = %q, want %q (6 digits)", defaultCode, explicit6Code)
	}

	// Verify GenerateWithPeriodAndDigits matches explicit SHA1 call
	pdCode, err := GenerateWithPeriodAndDigits(b32Secret, ts59, 30, 8)
	if err != nil {
		t.Fatalf("GenerateWithPeriodAndDigits failed: %v", err)
	}
	if pdCode != sha1Code {
		t.Fatalf("GenerateWithPeriodAndDigits = %q, want %q", pdCode, sha1Code)
	}
}

func TestGenerateOptions(t *testing.T) {
	rawSecret := []byte("12345678901234567890")
	b32Secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(rawSecret)
	ts := time.Unix(1111111109, 0).UTC()

	// RFC 6238 vector: 1111111109s -> 8-digit SHA1 is 07081804
	got8, err := Generate(b32Secret, ts, nil, WithDigits(8), WithPeriod(30), WithAlgorithm(AlgorithmSHA1))
	if err != nil {
		t.Fatalf("Generate with options failed: %v", err)
	}
	if got8 != "07081804" {
		t.Fatalf("Generate with options = %q, want %q", got8, "07081804")
	}

	gotSHA256, err := Generate(b32Secret, ts, WithDigits(8), WithAlgorithm(AlgorithmSHA256))
	if err != nil {
		t.Fatalf("Generate with SHA256 option failed: %v", err)
	}
	wantSHA256, err := GenerateWithAlgorithm(b32Secret, ts, 30, 8, AlgorithmSHA256)
	if err != nil {
		t.Fatalf("GenerateWithAlgorithm SHA256 failed: %v", err)
	}
	if gotSHA256 != wantSHA256 {
		t.Fatalf("Generate with SHA256 option = %q, want %q", gotSHA256, wantSHA256)
	}
}

func TestGenerateDigitsRange(t *testing.T) {
	secret := "JBSWY3DPEHPK3PXP"
	now := time.Unix(1700000000, 0).UTC()

	for digits := 1; digits <= 9; digits++ {
		code, err := GenerateWithAlgorithm(secret, now, 30, digits, AlgorithmSHA1)
		if err != nil {
			t.Fatalf("digits=%d unexpected error: %v", digits, err)
		}
		if len(code) != digits {
			t.Fatalf("digits=%d produced length %d (%q)", digits, len(code), code)
		}
	}
}

func TestTimeBoundariesAndRemaining(t *testing.T) {
	secret := "JBSWY3DPEHPK3PXP"

	t29 := time.Unix(29, 0).UTC()
	t30 := time.Unix(30, 0).UTC()
	t0 := time.Unix(0, 0).UTC()

	rem29, err := RemainingWithPeriod(t29, 30)
	if err != nil {
		t.Fatalf("RemainingWithPeriod(29) error: %v", err)
	}
	if rem29 != 1 {
		t.Fatalf("RemainingWithPeriod(29) = %d, want 1", rem29)
	}

	rem30, err := RemainingWithPeriod(t30, 30)
	if err != nil {
		t.Fatalf("RemainingWithPeriod(30) error: %v", err)
	}
	if rem30 != 30 {
		t.Fatalf("RemainingWithPeriod(30) = %d, want 30", rem30)
	}

	code29, err := GenerateWithAlgorithm(secret, t29, 30, 6, AlgorithmSHA1)
	if err != nil {
		t.Fatalf("Generate(29) error: %v", err)
	}
	code30, err := GenerateWithAlgorithm(secret, t30, 30, 6, AlgorithmSHA1)
	if err != nil {
		t.Fatalf("Generate(30) error: %v", err)
	}
	if code29 == code30 {
		t.Fatalf("expected different TOTP codes across period boundary 29s vs 30s, both %q", code29)
	}

	// Unix epoch 0 should succeed with remaining == period
	if _, err := GenerateWithAlgorithm(secret, t0, 30, 6, AlgorithmSHA1); err != nil {
		t.Fatalf("Generate(epoch 0) unexpected error: %v", err)
	}
	rem0, err := Remaining(t0)
	if err != nil || rem0 != 30 {
		t.Fatalf("Remaining(epoch 0) = (%d, %v), want (30, nil)", rem0, err)
	}
}

func TestVerify(t *testing.T) {
	secret := "JBSWY3DPEHPK3PXP"
	baseTime := time.Unix(1000, 0).UTC()
	prevTime := baseTime.Add(-30 * time.Second)
	nextTime := baseTime.Add(30 * time.Second)
	farFutureTime := baseTime.Add(90 * time.Second)

	prevCode, err := Generate(secret, prevTime)
	if err != nil {
		t.Fatalf("Generate(prevTime) failed: %v", err)
	}
	currCode, err := Generate(secret, baseTime)
	if err != nil {
		t.Fatalf("Generate(baseTime) failed: %v", err)
	}
	nextCode, err := Generate(secret, nextTime)
	if err != nil {
		t.Fatalf("Generate(nextTime) failed: %v", err)
	}

	ok, err := Verify(secret, currCode, baseTime, 0)
	if err != nil || !ok {
		t.Fatalf("Verify exact match = (%v, %v), want (true, nil)", ok, err)
	}

	ok, err = Verify(secret, prevCode, baseTime, 0)
	if err != nil || ok {
		t.Fatalf("Verify prevCode with skew=0 = (%v, %v), want (false, nil)", ok, err)
	}

	ok, err = Verify(secret, prevCode, baseTime, 1)
	if err != nil || !ok {
		t.Fatalf("Verify prevCode with skew=1 = (%v, %v), want (true, nil)", ok, err)
	}
	ok, err = Verify(secret, nextCode, baseTime, 1)
	if err != nil || !ok {
		t.Fatalf("Verify nextCode with skew=1 = (%v, %v), want (true, nil)", ok, err)
	}

	farCode, err := Generate(secret, farFutureTime)
	if err != nil {
		t.Fatalf("Generate(farFutureTime) failed: %v", err)
	}
	ok, err = Verify(secret, farCode, baseTime, 1)
	if err != nil || ok {
		t.Fatalf("Verify out-of-window code = (%v, %v), want (false, nil)", ok, err)
	}

	ok, err = Verify(secret, "123", baseTime, 1)
	if err != nil || ok {
		t.Fatalf("Verify wrong length code = (%v, %v), want (false, nil)", ok, err)
	}

	code8, err := Generate(secret, baseTime, WithDigits(8), WithPeriod(60), WithAlgorithm(AlgorithmSHA256))
	if err != nil {
		t.Fatalf("Generate custom options failed: %v", err)
	}
	ok, err = Verify(secret, code8, baseTime, 1, WithDigits(8), WithPeriod(60), WithAlgorithm(AlgorithmSHA256))
	if err != nil || !ok {
		t.Fatalf("Verify custom options = (%v, %v), want (true, nil)", ok, err)
	}

	_, err = Verify(secret, currCode, baseTime, -1)
	if !errors.Is(err, ErrInvalidSkew) {
		t.Fatalf("Verify negative skew err = %v, want %v", err, ErrInvalidSkew)
	}

	highTime := time.Unix(1<<61, 0).UTC()
	ok, err = Verify(secret, farCode, highTime, 32, WithPeriod(int64(1)<<58))
	if err != nil || ok {
		t.Fatalf("Verify large period overflow = (%v, %v), want (false, nil)", ok, err)
	}

	ok, err = Verify(secret, farCode, highTime, 2, WithPeriod(int64(1)<<60))
	if err != nil || ok {
		t.Fatalf("Verify near MaxInt64 overflow = (%v, %v), want (false, nil)", ok, err)
	}
}

func TestInvalidInputsAndSentinelErrors(t *testing.T) {
	validSecret := "JBSWY3DPEHPK3PXP"
	validTime := time.Unix(1700000000, 0).UTC()
	beforeEpoch := time.Unix(-1, 0).UTC()

	tests := []struct {
		name    string
		secret  string
		t       time.Time
		period  int64
		digits  int
		alg     Algorithm
		wantErr error
	}{
		{name: "empty secret", secret: "", t: validTime, period: 30, digits: 6, alg: AlgorithmSHA1, wantErr: ErrEmptySecret},
		{name: "whitespace and dashes only", secret: " - \n\t ", t: validTime, period: 30, digits: 6, alg: AlgorithmSHA1, wantErr: ErrEmptySecret},
		{name: "only padding equals", secret: "====", t: validTime, period: 30, digits: 6, alg: AlgorithmSHA1, wantErr: ErrEmptySecret},
		{name: "invalid base32 char 1/8/9/0", secret: "INVALID!@#1890", t: validTime, period: 30, digits: 6, alg: AlgorithmSHA1, wantErr: ErrInvalidSecret},
		{name: "zero period", secret: validSecret, t: validTime, period: 0, digits: 6, alg: AlgorithmSHA1, wantErr: ErrInvalidPeriod},
		{name: "negative period", secret: validSecret, t: validTime, period: -30, digits: 6, alg: AlgorithmSHA1, wantErr: ErrInvalidPeriod},
		{name: "digits too small (0)", secret: validSecret, t: validTime, period: 30, digits: 0, alg: AlgorithmSHA1, wantErr: ErrInvalidDigits},
		{name: "digits too large (10)", secret: validSecret, t: validTime, period: 30, digits: 10, alg: AlgorithmSHA1, wantErr: ErrInvalidDigits},
		{name: "unsupported algorithm", secret: validSecret, t: validTime, period: 30, digits: 6, alg: Algorithm("MD5")},
		{name: "timestamp before epoch", secret: validSecret, t: beforeEpoch, period: 30, digits: 6, alg: AlgorithmSHA1, wantErr: ErrBeforeEpoch},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			code, err := GenerateWithAlgorithm(tc.secret, tc.t, tc.period, tc.digits, tc.alg)
			if err == nil {
				t.Fatalf("expected error for %s, got nil (code=%q)", tc.name, code)
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("error for %s = %v, want %v", tc.name, err, tc.wantErr)
			}
		})
	}

	if _, err := RemainingWithPeriod(validTime, 0); !errors.Is(err, ErrInvalidPeriod) {
		t.Fatalf("RemainingWithPeriod with period=0 err = %v, want %v", err, ErrInvalidPeriod)
	}
	if _, err := RemainingWithPeriod(beforeEpoch, 30); !errors.Is(err, ErrBeforeEpoch) {
		t.Fatalf("RemainingWithPeriod before epoch err = %v, want %v", err, ErrBeforeEpoch)
	}
}
