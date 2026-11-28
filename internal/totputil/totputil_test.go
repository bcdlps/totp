package totputil

import (
	"encoding/base32"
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

	// RFC 6238 test timestamp: 59s -> counter 1 for 30s period
	ts59 := time.Unix(59, 0).UTC()

	sha1Code, err := GenerateWithAlgorithm(b32Secret, ts59, 30, 8, AlgorithmSHA1)
	if err != nil {
		t.Fatalf("SHA1 generate failed: %v", err)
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

func TestInvalidInputs(t *testing.T) {
	validSecret := "JBSWY3DPEHPK3PXP"
	validTime := time.Unix(1700000000, 0).UTC()
	beforeEpoch := time.Unix(-1, 0).UTC()

	tests := []struct {
		name   string
		secret string
		t      time.Time
		period int64
		digits int
		alg    Algorithm
	}{
		{name: "empty secret", secret: "", t: validTime, period: 30, digits: 6, alg: AlgorithmSHA1},
		{name: "whitespace and dashes only", secret: " - \n\t ", t: validTime, period: 30, digits: 6, alg: AlgorithmSHA1},
		{name: "only padding equals", secret: "====", t: validTime, period: 30, digits: 6, alg: AlgorithmSHA1},
		{name: "invalid base32 char 1/8/9/0", secret: "INVALID!@#1890", t: validTime, period: 30, digits: 6, alg: AlgorithmSHA1},
		{name: "zero period", secret: validSecret, t: validTime, period: 0, digits: 6, alg: AlgorithmSHA1},
		{name: "negative period", secret: validSecret, t: validTime, period: -30, digits: 6, alg: AlgorithmSHA1},
		{name: "digits too small (0)", secret: validSecret, t: validTime, period: 30, digits: 0, alg: AlgorithmSHA1},
		{name: "digits too large (10)", secret: validSecret, t: validTime, period: 30, digits: 10, alg: AlgorithmSHA1},
		{name: "unsupported algorithm", secret: validSecret, t: validTime, period: 30, digits: 6, alg: Algorithm("MD5")},
		{name: "timestamp before epoch", secret: validSecret, t: beforeEpoch, period: 30, digits: 6, alg: AlgorithmSHA1},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			code, err := GenerateWithAlgorithm(tc.secret, tc.t, tc.period, tc.digits, tc.alg)
			if err == nil {
				t.Fatalf("expected error for %s, got nil (code=%q)", tc.name, code)
			}
		})
	}

	if _, err := RemainingWithPeriod(validTime, 0); err == nil {
		t.Fatal("RemainingWithPeriod with period=0 expected error, got nil")
	}
	if _, err := RemainingWithPeriod(beforeEpoch, 30); err == nil {
		t.Fatal("RemainingWithPeriod before epoch expected error, got nil")
	}
}
