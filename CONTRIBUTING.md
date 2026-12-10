# Contributing

Thanks for helping. Small, focused pull requests are easiest to review.

## Setup

Needs Go (see `go.mod`), `protoc`, and `make`.

```sh
make tools   # protoc plugins
make test    # generates code, runs tests with -race
```

`internal/store` tests need a Postgres: set `POSTGRES_TEST_DSN`, else they are skipped.
Copy `.env.example` to `.env` for local runs. Never commit `.env`, keys or certs.

## Pull requests

1. Open an issue first for anything bigger than a small fix.
2. Branch from `main`; one change per PR.
3. Add or update tests; `make test` and `gofmt -l .` must be clean.
4. Never log or store notification content: the gateway only relays encrypted payloads.
5. By contributing you agree your work is licensed under GPL-3.0 (see `LICENSE`).

## Commit messages

Short imperative subject (`Fix retry on APNs 429`), details in the body if needed.

## Security issues

Do not open a public issue. See [SECURITY.md](SECURITY.md).
