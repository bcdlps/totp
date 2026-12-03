package main

import (
	"bcdlps/totp/internal/totputil"
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

func fixedSecretReader(secret string, err error) secretReaderFunc {
	return func(_ io.Reader, out io.Writer) (string, error) {
		_, _ = io.WriteString(out, "Enter TOTP secret: \n")
		if err != nil {
			return "", err
		}
		return secret, nil
	}
}

func TestRunVerifyMode(t *testing.T) {
	secret := "JBSWY3DPEHPK3PXP"
	baseTime := time.Unix(1_700_000_000, 0).UTC()
	prevTime := baseTime.Add(-30 * time.Second)
	outOfWindowTime := baseTime.Add(90 * time.Second)

	exactCode, err := totputil.Generate(secret, baseTime)
	if err != nil {
		t.Fatalf("Generate(exactCode) failed: %v", err)
	}
	prevCode, err := totputil.Generate(secret, prevTime)
	if err != nil {
		t.Fatalf("Generate(prevCode) failed: %v", err)
	}
	farCode, err := totputil.Generate(secret, outOfWindowTime)
	if err != nil {
		t.Fatalf("Generate(farCode) failed: %v", err)
	}

	customCode, err := totputil.Generate(
		secret,
		baseTime,
		totputil.WithPeriod(60),
		totputil.WithDigits(8),
		totputil.WithAlgorithm(totputil.AlgorithmSHA256),
	)
	if err != nil {
		t.Fatalf("Generate(customCode) failed: %v", err)
	}

	tests := []struct {
		name       string
		args       []string
		stdin      string
		wantExit   int
		wantStdout string
		wantStderr string
	}{
		{
			name:       "exact code with flag",
			args:       []string{"--verify", "--skew", "0", "--code", exactCode},
			wantExit:   0,
			wantStdout: "valid",
		},
		{
			name:       "previous step accepted when skew=1",
			args:       []string{"--verify", "--skew", "1", "--code", prevCode},
			wantExit:   0,
			wantStdout: "valid",
		},
		{
			name:       "previous step rejected when skew=0",
			args:       []string{"--verify", "--skew", "0", "--code", prevCode},
			wantExit:   1,
			wantStderr: "invalid",
		},
		{
			name:       "out of skew window rejected",
			args:       []string{"--verify", "--skew", "1", "--code", farCode},
			wantExit:   1,
			wantStderr: "invalid",
		},
		{
			name:       "prompted code from stdin when --code omitted",
			args:       []string{"--verify", "--skew", "1"},
			stdin:      exactCode + "\n",
			wantExit:   0,
			wantStdout: "valid",
		},
		{
			name:       "custom algorithm and digits in verify mode",
			args:       []string{"--verify", "--skew", "1", "--period", "60", "--digits", "8", "--algorithm", "SHA256", "--code", customCode},
			wantExit:   0,
			wantStdout: "valid",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			exitCode := run(
				context.Background(),
				tc.args,
				strings.NewReader(tc.stdin),
				&stdout,
				&stderr,
				func() time.Time { return baseTime },
				fixedSecretReader(secret, nil),
			)

			if exitCode != tc.wantExit {
				t.Fatalf("exitCode = %d, want %d (stdout=%q, stderr=%q)", exitCode, tc.wantExit, stdout.String(), stderr.String())
			}
			if tc.wantStdout != "" && !strings.Contains(stdout.String(), tc.wantStdout) {
				t.Fatalf("stdout = %q, want substring %q", stdout.String(), tc.wantStdout)
			}
			if tc.wantStderr != "" && !strings.Contains(stderr.String(), tc.wantStderr) {
				t.Fatalf("stderr = %q, want substring %q", stderr.String(), tc.wantStderr)
			}
		})
	}
}

func TestRunValidationAndErrorExitPaths(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()

	tests := []struct {
		name       string
		args       []string
		stdin      string
		secret     string
		secretErr  error
		wantExit   int
		wantStderr string
	}{
		{
			name:       "unknown flag returns exit 2",
			args:       []string{"--unknown-flag"},
			wantExit:   2,
			wantStderr: "flag provided but not defined",
		},
		{
			name:       "conflicting gen and verify flags returns exit 2",
			args:       []string{"--gen", "--verify", "--code", "123456"},
			wantExit:   2,
			wantStderr: "cannot use -gen and -verify together",
		},
		{
			name:       "negative skew returns exit 2",
			args:       []string{"--verify", "--skew", "-1", "--code", "123456"},
			wantExit:   2,
			wantStderr: totputil.ErrInvalidSkew.Error(),
		},
		{
			name:       "zero period returns exit 2",
			args:       []string{"--period", "0"},
			wantExit:   2,
			wantStderr: totputil.ErrInvalidPeriod.Error(),
		},
		{
			name:       "digits out of range returns exit 2",
			args:       []string{"--digits", "10"},
			wantExit:   2,
			wantStderr: totputil.ErrInvalidDigits.Error(),
		},
		{
			name:       "invalid algorithm returns exit 2",
			args:       []string{"--algorithm", "MD5"},
			wantExit:   2,
			wantStderr: "unsupported algorithm",
		},
		{
			name:       "empty secret returns exit 1",
			args:       []string{"--verify", "--code", "123456"},
			secret:     "",
			secretErr:  totputil.ErrEmptySecret,
			wantExit:   1,
			wantStderr: totputil.ErrEmptySecret.Error(),
		},
		{
			name:       "invalid base32 secret in verify returns exit 2",
			args:       []string{"--verify", "--code", "123456"},
			secret:     "NOT-VALID-BASE32!!!",
			wantExit:   2,
			wantStderr: totputil.ErrInvalidSecret.Error(),
		},
		{
			name:       "missing code on empty stdin in verify returns exit 1",
			args:       []string{"--verify"},
			stdin:      "",
			secret:     "JBSWY3DPEHPK3PXP",
			wantExit:   1,
			wantStderr: "code cannot be empty",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			exitCode := run(
				context.Background(),
				tc.args,
				strings.NewReader(tc.stdin),
				&stdout,
				&stderr,
				func() time.Time { return now },
				fixedSecretReader(tc.secret, tc.secretErr),
			)

			if exitCode != tc.wantExit {
				t.Fatalf("exitCode = %d, want %d (stderr=%q)", exitCode, tc.wantExit, stderr.String())
			}
			if tc.wantStderr != "" && !strings.Contains(stderr.String(), tc.wantStderr) {
				t.Fatalf("stderr = %q, want substring %q", stderr.String(), tc.wantStderr)
			}
		})
	}
}

func TestRunGenerateModeCancelsCleanly(t *testing.T) {
	secret := "JBSWY3DPEHPK3PXP"
	now := time.Unix(1_700_000_000, 0).UTC()
	wantCode, err := totputil.Generate(secret, now)
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	var stdout, stderr bytes.Buffer

	done := make(chan int, 1)
	go func() {
		done <- run(
			ctx,
			[]string{},
			strings.NewReader(""),
			&stdout,
			&stderr,
			func() time.Time { return now },
			fixedSecretReader(secret, nil),
		)
	}()

	time.Sleep(25 * time.Millisecond)
	cancel()

	exitCode := <-done
	if exitCode != 0 {
		t.Fatalf("exitCode = %d, want 0 (stderr=%q)", exitCode, stderr.String())
	}
	if !strings.Contains(stdout.String(), wantCode) {
		t.Fatalf("stdout = %q, want generated code %q", stdout.String(), wantCode)
	}
	if !strings.Contains(stderr.String(), "exited") {
		t.Fatalf("stderr = %q, want 'exited'", stderr.String())
	}
}

func TestReadCodePrompt(t *testing.T) {
	tests := []struct {
		name       string
		input      string
		wantCode   string
		wantErrSub string
		wantPrompt string
	}{
		{
			name:       "valid code with newline",
			input:      "123456\n",
			wantCode:   "123456",
			wantPrompt: "Enter TOTP code: ",
		},
		{
			name:       "valid code with surrounding whitespace",
			input:      "  654321 \t\r\n",
			wantCode:   "654321",
			wantPrompt: "Enter TOTP code: ",
		},
		{
			name:       "valid code without trailing newline at EOF",
			input:      "987654",
			wantCode:   "987654",
			wantPrompt: "Enter TOTP code: ",
		},
		{
			name:       "empty line returns empty error",
			input:      "\n",
			wantErrSub: "code cannot be empty",
			wantPrompt: "Enter TOTP code: ",
		},
		{
			name:       "whitespace only line returns empty error",
			input:      "   \t  \r\n",
			wantErrSub: "code cannot be empty",
			wantPrompt: "Enter TOTP code: ",
		},
		{
			name:       "immediate EOF returns empty error",
			input:      "",
			wantErrSub: "code cannot be empty",
			wantPrompt: "Enter TOTP code: ",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			got, err := readCodePrompt(strings.NewReader(tc.input), &out)

			if out.String() != tc.wantPrompt {
				t.Fatalf("prompt = %q, want %q", out.String(), tc.wantPrompt)
			}

			if tc.wantErrSub != "" {
				if err == nil {
					t.Fatalf("expected error containing %q, got nil (code=%q)", tc.wantErrSub, got)
				}
				if !strings.Contains(err.Error(), tc.wantErrSub) {
					t.Fatalf("error = %q, want substring %q", err.Error(), tc.wantErrSub)
				}
				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.wantCode {
				t.Fatalf("code = %q, want %q", got, tc.wantCode)
			}
		})
	}
}

func TestRunVerifyInputOrder(t *testing.T) {
	secret := "JBSWY3DPEHPK3PXP"
	baseTime := time.Unix(1_700_000_000, 0).UTC()
	code, err := totputil.Generate(secret, baseTime)
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}

	var events []string
	var stdout, stderr bytes.Buffer

	exitCode := run(
		context.Background(),
		[]string{"--verify", "--skew", "1"},
		strings.NewReader(code+"\n"),
		&stdout,
		&stderr,
		func() time.Time { return baseTime },
		func(_ io.Reader, out io.Writer) (string, error) {
			events = append(events, "readSecret")
			_, _ = io.WriteString(out, "Enter TOTP secret: \n")
			return secret, nil
		},
	)

	if exitCode != 0 {
		t.Fatalf("exitCode = %d, want 0 (stderr=%q)", exitCode, stderr.String())
	}

	codePromptIdx := strings.Index(stderr.String(), "Enter TOTP code: ")
	secretPromptIdx := strings.Index(stderr.String(), "Enter TOTP secret: ")
	if codePromptIdx < 0 || secretPromptIdx < 0 || codePromptIdx > secretPromptIdx {
		t.Fatalf("expected code prompt before secret prompt, got stderr=%q", stderr.String())
	}
	if len(events) != 1 || events[0] != "readSecret" {
		t.Fatalf("unexpected secret reader events: %v", events)
	}
}

type errReader struct {
	err error
}

func (r errReader) Read(_ []byte) (int, error) {
	return 0, r.err
}

func TestDefaultReadSecretNonTerminal(t *testing.T) {
	tests := []struct {
		name       string
		input      io.Reader
		wantSecret string
		wantErr    error
		wantErrSub string
		wantPrompt string
	}{
		{
			name:       "valid piped secret normalized to uppercase",
			input:      strings.NewReader("  jbswy3dpehpk3pxp \n"),
			wantSecret: "JBSWY3DPEHPK3PXP",
			wantPrompt: "Enter TOTP secret: \n",
		},
		{
			name:       "valid piped secret without trailing newline at EOF",
			input:      strings.NewReader("gezdgnbvgy3tqojq"),
			wantSecret: "GEZDGNBVGY3TQOJQ",
			wantPrompt: "Enter TOTP secret: \n",
		},
		{
			name:       "empty piped input returns ErrEmptySecret",
			input:      strings.NewReader(""),
			wantErr:    totputil.ErrEmptySecret,
			wantPrompt: "Enter TOTP secret: \n",
		},
		{
			name:       "whitespace and newline only returns ErrEmptySecret",
			input:      strings.NewReader("  \t\r\n"),
			wantErr:    totputil.ErrEmptySecret,
			wantPrompt: "Enter TOTP secret: \n",
		},
		{
			name:       "reader failure wraps underlying error",
			input:      errReader{err: errors.New("pipe broken")},
			wantErrSub: "failed to read secret",
			wantPrompt: "Enter TOTP secret: ",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			got, err := defaultReadSecret(tc.input, &out)

			if out.String() != tc.wantPrompt {
				t.Fatalf("prompt = %q, want %q", out.String(), tc.wantPrompt)
			}

			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("error = %v, want %v (got secret=%q)", err, tc.wantErr, got)
				}
				return
			}

			if tc.wantErrSub != "" {
				if err == nil {
					t.Fatalf("expected error containing %q, got nil (secret=%q)", tc.wantErrSub, got)
				}
				if !strings.Contains(err.Error(), tc.wantErrSub) {
					t.Fatalf("error = %q, want substring %q", err.Error(), tc.wantErrSub)
				}
				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.wantSecret {
				t.Fatalf("secret = %q, want %q", got, tc.wantSecret)
			}
		})
	}
}
