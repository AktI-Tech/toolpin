# Data formats

toolpin writes and reads a few formats that other tools (and the planned Rust port, see
[rust-port.md](rust-port.md)) must handle the same way. Every format below has a JSON
Schema in [schemas/](../schemas/) and test vectors in [conformance/](../conformance/).
None of them depends on Python behaviour.

| Format | Schema | Notes |
|---|---|---|
| Lockfile (`toolpin.lock`) | `schemas/lockfile.v1.schema.json` | `version: 1`; optional `prompts`, `resources`, `resourceTemplates` sections |
| Policy (YAML) | `schemas/policy.v1.schema.json` | `version: 1`; unknown top-level keys are rejected |
| Audit log (JSONL) | `schemas/audit-record.v1.schema.json` | one record per line, hash-chained |
| SARIF output | `schemas/sarif-profile.v1.schema.json` | the subset of SARIF 2.1.0 toolpin emits |
| OTel span file (JSONL) | `schemas/otel-span.v1.schema.json` | `--otel file` output |
| Relay vectors | `schemas/conformance-relay.v1.schema.json` | see conformance/README.md |

## Canonical JSON and hashes

Fingerprints (`sha256:<hex>`) are SHA-256 over canonical JSON:

- object keys sorted by Unicode code point, no duplicate keys;
- no whitespace between tokens; `,` and `:` separators;
- strings as UTF-8, no `\u` escaping of non-ASCII characters; the escapes JSON requires
  (quotation mark, backslash and control characters) use the short forms where JSON has them and `\u00XX`
  otherwise;
- integers in plain decimal; other numbers in the shortest form that round-trips, with an
  exponent written `e+NN`/`e-NN` for very large or small values;
- `NaN` and `Infinity` are not allowed.

This is close to RFC 8785 (JCS). Two known differences, both rare in tool definitions:
JCS sorts keys by UTF-16 code units (differs only for characters outside the Basic
Multilingual Plane), and JCS number formatting differs for some exponent forms. Moving to
full JCS would change fingerprints, so it will come with a lockfile version bump.
`conformance/canonical.json` pins the current behaviour.

A tool fingerprint covers `name`, `title`, `description`, `inputSchema`, `outputSchema`
and `annotations`. Prompts cover `name`, `title`, `description`, `arguments`; resources
`uri`, `name`, `title`, `description`, `mimeType`; resource templates the same with
`uriTemplate` instead of `uri`.

## Confirmation token (MRTR `requestState`)

```
toolpin.v1.<payload>.<mac>
```

- `payload` is base64url (no padding) of canonical JSON
  `{"v":1,"p":<principal>,"t":<tool>,"d":<sha256 of canonical {"name","arguments"}>,"exp":<unix seconds>,"n":<random nonce>}`;
- `mac` is base64url (no padding) of HMAC-SHA256 over the ASCII text
  `toolpin.v1.<payload>`, keyed with 32 random bytes made when the proxy starts;
- a token is valid once, for the same session, tool and arguments, until `exp`
  (default 600 s). A restart invalidates every token.

The key never leaves the process and is never logged. Clients treat the token as opaque.

## Policy regular expressions

Policy `regex` values should use the portable subset that both Python's `re` and the Rust
`regex` crate accept with the same meaning: no look-ahead or look-behind, no
back-references, no atomic groups, possessive quantifiers or conditionals. toolpin warns
(`toolpin run` prints the warning and it is in `Policy.warnings`) when a policy uses
anything outside the subset. Matching is a search over the whole argument string; anchor
with `^` and `$` when you mean the whole value.

## YAML

Policies are YAML 1.2-style data: mappings, lists, strings, numbers and booleans. Write
modes as strings (`mode: "off"`). For YAML 1.1 loaders that read an unquoted `off` as
`false`, toolpin treats `false` as `"off"` for mode fields, so both spellings mean the same.
Anchors, tags and merge keys are not needed and should not be used.
