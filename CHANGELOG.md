# Changelog

## Unreleased

- chore: update github.com/bborbe/errors to v1.7.5

## v0.1.3

- fix: stop a long scan or a named-pipe open promptly on SIGINT/SIGTERM with a non-zero exit, and apply `--repair` writes only after the whole file is scanned so an interrupted repair leaves the log unchanged

## v0.1.2

- chore: update github.com/bborbe/errors to v1.7.4, github.com/onsi/ginkgo/v2 to v2.35.0

## v0.1.1

- fix: satisfy golangci-lint — bounds-check the uint64 base offset before conversion, drop the uint32→int32/byte conversions (gosec G115), split `Scan`/`scanFile` into helpers (gocognit), preallocate test slices (prealloc)
- fix: bump golang.org/x/net to v0.64.0 (with x/sync, x/sys, x/text, x/tools) to clear the trivy HIGH CVEs CVE-2026-97044 and CVE-2026-97047 on CI
- fix: report a batch shorter than the 21-byte header and a base offset above MaxInt64 as unrepairable findings instead of panicking or aborting the scan

## v0.1.0

- feat: scan Kafka `.log` segment files and verify every record batch's CRC32C, reporting each corrupt batch with topic, partition, base offset, byte position and stored/computed CRC
- feat: repair unique single-byte corruption in place (flip the byte back + rewrite the stored CRC) only when the candidate is unique and the record set still parses; anything else is reported unrepairable and raises an `attention-ask post` alert, never silently patched
