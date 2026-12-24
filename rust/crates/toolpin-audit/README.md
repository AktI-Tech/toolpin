# toolpin-audit

Hash-chained JSONL audit log record types, canonical line serialization, and tamper-evident chain verification for [toolpin](https://github.com/AktI-Tech/toolpin) (`v0.5.0` conformance suite).

Built by **Akai Tek SI Lab** (AKT Tech Publishing).

- Repository: <https://github.com/AktI-Tech/toolpin>
- Documentation & site: <https://akti-tech.github.io/toolpin/>
- API docs: <https://docs.rs/toolpin-audit>
- License: Apache-2.0

## What it provides

- `AuditRecord` v1 representation supporting Stage 4 `policy_sha256` and optional hash-only identity fields via `extra`.
- `verify_bytes` and `verify_path` producing byte-for-byte compatible verification messages with Python `toolpin.audit`.
- `record_hash` and `record_line` helpers matching Python's audit writer.
