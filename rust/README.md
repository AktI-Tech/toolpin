# toolpin Stage 5: Rust rewrite foundation

Early groundwork for the Rust rewrite planned in [`docs/rust-port.md`](../docs/rust-port.md).
Built by Akai Tek SI Lab. The Python package in `src/toolpin` is unchanged and remains the
reference implementation; nothing here is built or published yet.

## Layout

The workspace lives in `rust/` so the Python packaging at the repository root is untouched.
Crates mirror Python modules, as in the crate table in `docs/rust-port.md`:

| Crate | Python module | Status |
|---|---|---|
| `toolpin-canonical` | `canonical.py` | canonical JSON, SHA-256 hex, tool fingerprint |
| `toolpin-findings` | `findings.py`, `references.py` | `Finding`, `Severity`, OpenCRE/ASVS 4.0.3/CWE references and lookup order |
| `toolpin-lock` | `lockfile.py`, `signing.py`, `provenance.py` | lockfile v1 types (unsigned and with `provenance`), canonical digest, identity/issuer matching, provenance diff, URL sanitizing |
| `toolpin-audit` | `audit.py` | audit record type, hash-chain verifier, log line writer |
| `toolpin-http` | `http_proxy.py` (pure checks only) | Origin/Host/MCP-Protocol-Version/Mcp-Method/Mcp-Name checks, Base64 sentinel decoding, SSRF IP and URL checks |
| `toolpin-conformance` | (tests) | `tests/conformance.rs`, loads the real files in `conformance/` |

Not started yet: `toolpin-screen`, `toolpin-redact`, `toolpin-policy`, `toolpin-sarif`,
`toolpin-mcp`, `toolpin-confirm`, `toolpin-otel`, `toolpin-proxy`, `toolpin-cli`, the OWASP rule
map, and Sigstore bundle verification itself (only the digest and identity policy are here).

## Build and test

```bash
cd rust
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --all --check
```

`unsafe` is forbidden in every crate (`[workspace.lints.rust] unsafe_code = "forbid"`).

## Dependencies (pinned in `rust/Cargo.lock`)

| Crate | Version | Why |
|---|---|---|
| `serde` | 1.0.230 | derives |
| `serde_json` | 1.0.157 (`arbitrary_precision`, `float_roundtrip`) | keeps the exact number token: integers beyond 64 bits and `1` vs `1.0` survive parsing, as with Python `json` |
| `sha2` | 0.11.0 | SHA-256. 0.11.3 needs rustc >= 1.88; this toolchain is 1.85.1 |
| `thiserror` | 2.0.24 | error types |
| `base64` | 0.23.1 | MCP Base64 sentinel decoding (trailing bits allowed, as Python's `validate=True`) |
| `regex` | 1.13.2 | `--cert-identity-regexp` matching |

Hex encoding is a few lines, so no `hex` crate is used.

## Python and Rust differences found so far

* **Float formatting.** `serde_json` writes the same shortest digits as Python but not the
  same layout (`1e-7` vs `1e-07`, `1e-5` vs `0.00001`, `1e15` vs `1e+15`).
  `toolpin-canonical` reformats to Python's layout. Checked byte for byte against Python on
  26,004 random and edge-case documents.
* **Number parsing.** With `arbitrary_precision`, `serde_json` keeps `-0` as `-0`; Python
  reads it as `0`. Overflow (`1e400`) stays a big token in `serde_json`, while Python gives
  `inf`; underflow (`1e-400`) becomes `0.0` in both once converted to `f64`.
* **Non-standard JSON.** Python `json.loads` accepts `NaN`, `Infinity`, `-Infinity` and lone
  surrogate escapes (`"\ud800"`); `serde_json` rejects all of them. Lone surrogates cannot be
  hashed in Python either (`UnicodeEncodeError` when encoding to UTF-8).
* **Nesting.** `serde_json` stops at 128 levels; Python raises `RecursionError` much deeper.
* **Key order.** Rust `str` order equals Unicode code-point order, so sorted keys match
  Python, including keys outside the Basic Multilingual Plane (unlike JCS UTF-16 order).
* **SSRF IP tables depend on the Python version.** `ipaddress` changed in 3.12: 6to4
  (`2002::/16`), `3fff::/20` and `64:ff9b:1::/48` became non-global, `2001:20::/28` and
  `2001:30::/28` became global, and IPv4-mapped loopback/multicast/unspecified addresses
  gained those properties. So `toolpin http` on Python 3.11 and on 3.12/3.13 can disagree
  about the same upstream address. The Rust checks default to the 3.12/3.13 tables
  (`IpTables::Py312Plus`); `IpTables::Py311` selects the older ones.
* **Base64 sentinel.** Python's `b64decode(validate=True)` accepts non-zero trailing bits
  (`YR==` decodes to `a`); the `base64` crate rejects them unless
  `with_decode_allow_trailing_bits(true)` is set, which is what the Rust port does.
* **Errors vs. exceptions.** Python raises on a non-object audit line (`TypeError`) and on an
  invalid port or IPv6 literal in `sanitize_url` (`ValueError`). Rust returns a failed
  verification or `None` instead.
* **Provenance null vs. absent.** Serde reads a JSON `null` into `Option<Option<T>>` as
  `None` by default, which would drop explicit nulls and change the signed digest. The
  provenance struct uses a custom deserializer so absent and `null` stay different. Digests
  are always computed from the parsed JSON value.
