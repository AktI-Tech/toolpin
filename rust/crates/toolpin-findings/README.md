# toolpin-findings

Security finding types, severity ordering, and OpenCRE / OWASP ASVS 4.0.3 / CWE reference lookup for [toolpin](https://github.com/AktI-Tech/toolpin) (`v0.5.0` conformance suite).

Built by **Akai Tek SI Lab** (AKT Tech Publishing).

- Repository: <https://github.com/AktI-Tech/toolpin>
- Documentation & site: <https://akti-tech.github.io/toolpin/>
- API docs: <https://docs.rs/toolpin-findings>
- License: Apache-2.0

## What it provides

- `Finding` and `Severity` data types with Unicode code-point-safe evidence truncation.
- `ReferencesCatalog` loader and hierarchical lookup (`<rule>@<location>` -> `<family>@<location>` -> `<rule>` -> `<family>`) for `conformance/references.json`.
- OpenCRE and CWE URL helpers.
