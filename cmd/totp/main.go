package main

import (
	"bcdlps/totp/internal/totputil"
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"
)

func main() {
	_ = flag.Bool("gen", false, "generate TOTP code")
	period := flag.Int64("period", 30, "TOTP time step in seconds")
	digits := flag.Int("digits", 6, "number of TOTP digits (1-9)")
	algRaw := flag.String("algorithm", "SHA1", "HMAC algorithm: SHA1, SHA256, or SHA512")
	flag.Parse()

	if *period <= 0 {
		fmt.Fprintln(os.Stderr, "period must be greater than zero")
		os.Exit(2)
	}
	if *digits < 1 || *digits > 9 {
		fmt.Fprintln(os.Stderr, "digits must be between 1 and 9")
		os.Exit(2)
	}

	alg, err := totputil.ParseAlgorithm(*algRaw)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}

	secret, err := readSecretPrompt()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	if err := printTOTP(secret, time.Now(), *period, *digits, alg); err != nil {
		fmt.Fprintln(os.Stderr, "failed to generate TOTP code:", err)
		os.Exit(1)
	}

	for {
		select {
		case <-ctx.Done():
			fmt.Fprintln(os.Stderr, "\nexited")
			return
		case now := <-ticker.C:
			if err := printTOTP(secret, now, *period, *digits, alg); err != nil {
				fmt.Fprintln(os.Stderr, "failed to generate TOTP code:", err)
				os.Exit(1)
			}
		}
	}
}

func readSecretPrompt() (string, error) {
	fmt.Fprint(os.Stderr, "Enter TOTP secret: ")
	secretBytes, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", fmt.Errorf("failed to read secret: %w", err)
	}
	defer clear(secretBytes)

	secret := strings.ToUpper(strings.TrimSpace(string(secretBytes)))
	if secret == "" {
		return "", fmt.Errorf("secret cannot be empty")
	}
	return secret, nil
}

func printTOTP(secret string, now time.Time, period int64, digits int, alg totputil.Algorithm) error {
	code, err := totputil.GenerateWithAlgorithm(secret, now, period, digits, alg)
	if err != nil {
		return err
	}

	rem, err := totputil.RemainingWithPeriod(now, period)
	if err != nil {
		return err
	}

	fmt.Printf("\r[%s] Code: %s  (expires in %2ds)   ", alg, code, rem)
	return nil
}
