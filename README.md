# totp

Time-based one-time password CLI.

## Build & Run

```bash
go build -o totp ./cmd/totp
```

Generate a code with a live countdown (prompts for the secret; also works with piped input):

```bash
./totp
./totp -gen -digits 8 -period 60 -algorithm SHA256
printf "JBSWY3DPEHPK3PXP\n" | ./totp
```

Verify a code (prompts for the code if `-code` is omitted):

```bash
./totp -verify -code 261203
./totp -verify -skew 2 -algorithm SHA256
```

## Flags

| Flag         | Default | Description                                         |
| ------------ | ------- | --------------------------------------------------- |
| `-gen`       | `false` | Generate mode (cannot be used with `-verify`)       |
| `-verify`    | `false` | Verify a TOTP code instead of generating            |
| `-code`      | `""`    | Code to check in `-verify` mode (prompted if empty) |
| `-skew`      | `1`     | Allowed time steps before and after current time    |
| `-period`    | `30`    | Time step in seconds (greater than 0)               |
| `-digits`    | `6`     | Code length (`1`–`9`)                               |
| `-algorithm` | `SHA1`  | Hash algorithm: `SHA1`, `SHA256`, or `SHA512`       |

## License

[MIT](./LICENSE)
