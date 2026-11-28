# totp

Time-based One-Time Password

## Build & Run

```bash
go build -o totp ./cmd/totp

```

```bash
./totp -gen
./totp -gen -digits 8 -period 60 -algorithm SHA256
```

## Flags

| Flag         | Default | Description                                   |
| ------------ | ------- | --------------------------------------------- |
| `-gen`       | `false` | Generate TOTP code with live countdown        |
| `-period`    | `30`    | Time step in seconds (must be greater than 0) |
| `-digits`    | `6`     | Number of output digits (`1`–`9`)             |
| `-algorithm` | `SHA1`  | HMAC algorithm: `SHA1`, `SHA256`, or `SHA512` |

## License

[MIT](./LICENSE)
