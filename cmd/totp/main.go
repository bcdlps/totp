package main

import (
	"bcdlps/totp/internal/totputil"
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"
)

type secretReaderFunc func(in io.Reader, out io.Writer) (string, error)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr, time.Now, defaultReadSecret)
	stop()
	os.Exit(code)
}

func run(
	ctx context.Context,
	args []string,
	stdin io.Reader,
	stdout io.Writer,
	stderr io.Writer,
	nowFn func() time.Time,
	readSecret secretReaderFunc,
) int {
	fs := flag.NewFlagSet("totp", flag.ContinueOnError)
	fs.SetOutput(stderr)

	genMode := fs.Bool("gen", false, "generate TOTP code")
	verifyMode := fs.Bool("verify", false, "verify a TOTP code instead of generating")
	codeFlag := fs.String("code", "", "TOTP code to verify (prompted if omitted in -verify mode)")
	skew := fs.Int("skew", 1, "allowed time-step skew in both directions")
	period := fs.Int64("period", 30, "TOTP time step in seconds")
	digits := fs.Int("digits", 6, "number of TOTP digits (1-9)")
	algRaw := fs.String("algorithm", "SHA1", "HMAC algorithm: SHA1, SHA256, or SHA512")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	if *genMode && *verifyMode {
		fmt.Fprintln(stderr, "cannot use -gen and -verify together")
		return 2
	}
	if *period <= 0 {
		fmt.Fprintln(stderr, totputil.ErrInvalidPeriod)
		return 2
	}
	if *digits < 1 || *digits > 9 {
		fmt.Fprintln(stderr, totputil.ErrInvalidDigits)
		return 2
	}
	if *skew < 0 {
		fmt.Fprintln(stderr, totputil.ErrInvalidSkew)
		return 2
	}

	alg, err := totputil.ParseAlgorithm(*algRaw)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}

	var code string
	if *verifyMode {
		code = strings.TrimSpace(*codeFlag)
		if code == "" {
			code, err = readCodePrompt(stdin, stderr)
			if err != nil {
				fmt.Fprintln(stderr, err)
				return 1
			}
		}
	}

	secret, err := readSecret(stdin, stderr)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}

	opts := []totputil.Option{
		totputil.WithPeriod(*period),
		totputil.WithDigits(*digits),
		totputil.WithAlgorithm(alg),
	}

	if *verifyMode {
		return handleVerify(secret, code, nowFn(), *skew, opts, stdout, stderr)
	}

	return handleGenerate(ctx, secret, *period, alg, opts, nowFn, stdout, stderr)
}

func handleVerify(
	secret string,
	code string,
	now time.Time,
	skew int,
	opts []totputil.Option,
	stdout io.Writer,
	stderr io.Writer,
) int {
	valid, err := totputil.Verify(secret, code, now, skew, opts...)
	if err != nil {
		if errors.Is(err, totputil.ErrInvalidSkew) ||
			errors.Is(err, totputil.ErrInvalidPeriod) ||
			errors.Is(err, totputil.ErrInvalidDigits) ||
			errors.Is(err, totputil.ErrEmptySecret) ||
			errors.Is(err, totputil.ErrInvalidSecret) {
			fmt.Fprintln(stderr, "verification error:", err)
			return 2
		}
		fmt.Fprintln(stderr, "failed to verify TOTP code:", err)
		return 1
	}

	if valid {
		fmt.Fprintln(stdout, "valid")
		return 0
	}

	fmt.Fprintln(stderr, "invalid")
	return 1
}

func handleGenerate(
	ctx context.Context,
	secret string,
	period int64,
	alg totputil.Algorithm,
	opts []totputil.Option,
	nowFn func() time.Time,
	stdout io.Writer,
	stderr io.Writer,
) int {
	if err := printTOTP(stdout, secret, nowFn(), period, alg, opts); err != nil {
		fmt.Fprintln(stderr, "\nfailed to generate TOTP code:", err)
		return 1
	}

	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			fmt.Fprintln(stderr, "\nexited")
			return 0
		case now := <-ticker.C:
			if err := printTOTP(stdout, secret, now, period, alg, opts); err != nil {
				fmt.Fprintln(stderr, "\nfailed to generate TOTP code:", err)
				return 1
			}
		}
	}
}

func defaultReadSecret(in io.Reader, out io.Writer) (string, error) {
	fmt.Fprint(out, "Enter TOTP secret: ")

	var raw string
	if f, ok := in.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		secretBytes, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(out)
		if err != nil {
			return "", fmt.Errorf("failed to read secret: %w", err)
		}
		defer clear(secretBytes)
		raw = strings.TrimSpace(string(secretBytes))
	} else {
		var err error
		raw, err = readLineTrimmed(in)
		if err != nil {
			return "", fmt.Errorf("failed to read secret: %w", err)
		}
		fmt.Fprintln(out)
	}

	secret := strings.ToUpper(raw)
	if secret == "" {
		return "", totputil.ErrEmptySecret
	}
	return secret, nil
}

func readLineTrimmed(in io.Reader) (string, error) {
	reader := bufio.NewReader(in)
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

func readCodePrompt(in io.Reader, out io.Writer) (string, error) {
	fmt.Fprint(out, "Enter TOTP code: ")
	code, err := readLineTrimmed(in)
	if err != nil {
		return "", fmt.Errorf("failed to read code: %w", err)
	}
	if code == "" {
		return "", fmt.Errorf("code cannot be empty")
	}
	return code, nil
}

func printTOTP(w io.Writer, secret string, now time.Time, period int64, alg totputil.Algorithm, opts []totputil.Option) error {
	code, err := totputil.Generate(secret, now, opts...)
	if err != nil {
		return err
	}

	rem, err := totputil.RemainingWithPeriod(now, period)
	if err != nil {
		return err
	}

	fmt.Fprintf(w, "\r[%s] Code: %s  (expires in %2ds)   ", alg, code, rem)
	return nil
}
