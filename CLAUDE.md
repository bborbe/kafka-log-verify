# CLAUDE.md

Kafka log-file CRC verifier and single-byte repair tool.

## Build and test

- `make test` — Go tests (Ginkgo v2 + Gomega)
- `make precommit` — format, generate, test, lint/vet/vuln checks, license headers

## Layout

- `main.go` → `pkg/cli` (cobra + slog)
- `pkg/scanner` — batch parsing, CRC32C verification, single-byte candidate search, record parse validation, in-place repair

## Conventions

- Go module `github.com/bborbe/kafka-log-verify`; flat `pkg/<name>` layout; `github.com/bborbe/errors` for errors (no `fmt.Errorf`); cobra + slog for the CLI (no stdlib `flag`).
- Every change goes through a PR — see `[[Development Guide]]` in the Personal vault.
- No Claude attribution in commits or PR bodies.
