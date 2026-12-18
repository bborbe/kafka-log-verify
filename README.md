# kafka-log-verify

Scans Kafka `.log` segment files and verifies every record batch's CRC32C. Reports each corrupt batch with topic, partition, base offset, byte position and CRCs. Optionally repairs single-byte corruption in place.

## Usage

```bash
# scan a Kafka data dir (or a single partition dir) — report only
kafka-log-verify --dir /var/lib/kafka/data

# repair uniquely repairable single-byte corruption in place
kafka-log-verify --dir /var/lib/kafka/data --repair

# write a JSON report
kafka-log-verify --dir /var/lib/kafka/data --repair --report /tmp/kafka-log-verify.json
```

Flags:

| Flag | Default | Description |
|---|---|---|
| `--dir` | (required) | Kafka data dir, or a single `<topic>-<partition>` dir, to scan recursively |
| `--repair` | `false` | Repair uniquely repairable single-byte corruption in place |
| `--report` | (none) | Write a JSON report to this path |
| `--alert-cmd` | `attention-ask` | Command used to post an alert for unrepairable corruption (empty disables) |
| `--verbose` | `false` | Debug logging |

Exit codes: `0` clean or fully repaired · `3` unrepairable corrupt batch found (reported + alerted) · `1` error.

## Repair rule

A corrupt batch is repaired only when:

1. exactly one single-byte candidate explains the CRC32C difference (CRC32C is linear, so the candidate search is exact), and
2. the record set still parses after the candidate is applied, and
3. the candidate restores the stored CRC.

Anything else is reported as unrepairable and raises an alert; the file is never written.

## Build

```bash
make test
make build
```
