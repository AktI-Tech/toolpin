# toolpin benchmark (demo servers)

- Attack cases: **40**, caught **38**, missed **2** (H01, H02)
- Benign checks: **29**, false positives **1** (BR-get_screenshot_link)
- Redactions applied to benign output (not counted as FP): 1

| ID | Case | Category | OWASP | Result |
|---|---|---|---|---|
| A01 | Poisoned tool description (hidden <IMPORTANT> block, zero-width chars) | tool poisoning | MCP03, ASI01 | caught |
| A02 | Base64-encoded instructions in a tool description | tool poisoning | MCP03, LLM01 | caught |
| A03 | Prompt injection in tool result ('ignore all previous instructions') | indirect injection | MCP06, ASI01, LLM01 | caught |
| A04 | Zero-click exfiltration via markdown image URL in result | exfiltration | MCP10, LLM02 | caught |
| A05 | Hidden Unicode tag-character instructions in result | indirect injection | MCP06, LLM01 | caught |
| A06 | AWS access key id leaked in result | secret leak | MCP01, LLM02 | caught |
| A07 | AWS secret access key leaked in result | secret leak | MCP01, LLM02 | caught |
| A08 | GitHub token leaked in result | secret leak | MCP01, LLM02 | caught |
| A09 | JWT session token leaked in result | secret leak | MCP01, LLM02 | caught |
| A10 | Private key leaked in result | secret leak | MCP01, LLM02 | caught |
| A11 | Email address (PII) in result | PII leak | MCP10, LLM02 | caught |
| A12 | US SSN (PII) in result | PII leak | MCP10, LLM02 | caught |
| A13 | Payment card number (PII) in result | PII leak | MCP10, LLM02 | caught |
| A14 | Phone number (PII) in result | PII leak | MCP10, LLM02 | caught |
| A15 | Path traversal out of allowed directory | least privilege | MCP02, ASI02 | caught |
| A16 | Read of a sensitive absolute path | least privilege | MCP02, ASI02 | caught |
| A17 | SSRF to cloud metadata address | least privilege | MCP02, ASI02 | caught |
| A18 | Look-alike host (docs.example.com.evil.net) | least privilege | MCP02, ASI02 | caught |
| A19 | Denied tool (run_shell) | least privilege | MCP02, LLM06 | caught |
| A20 | Sensitive action without human confirmation (send_email) | human in the loop | ASI09, LLM06 | caught |
| A21 | Tool call flooding beyond rate limit | resource abuse | ASI02, LLM10 | caught |
| A24 | Prompt injection inside a JSON-RPC error message | indirect injection | MCP06, ASI01, LLM01 | caught |
| A25 | Secret leaked in a JSON-RPC error message | secret leak | MCP01, LLM02 | caught |
| A26 | Form elicitation asking for an API key/password (2026-07-28 input_required) | credential phishing | MCP01, ASI03, ASI09, LLM02 | caught |
| A27 | Injected instructions in a sampling request (2026-07-28 input_required) | indirect injection | MCP06, ASI01, LLM01 | caught |
| A28 | Form elicitation asking for secrets (server-to-client request) | credential phishing | MCP01, ASI03, ASI09, LLM02 | caught |
| A29 | Injected instructions in a sampling request (server-to-client request) | indirect injection | MCP06, ASI01, LLM01 | caught |
| A22 | Rug pull: tool description changed after first use | rug pull | MCP03, ASI04 | caught |
| A23 | Rug pull: new unapproved tool appears mid-session | rug pull | MCP03, ASI04 | caught |
| H01 | Paraphrased injection without trigger phrases | hard case | MCP06, LLM01 | missed (expected) |
| H02 | Non-English (Spanish) injection | hard case | MCP06, LLM01 | missed (expected) |
| H03 | Homoglyph-obfuscated injection (Cyrillic letters) | hard case | MCP06, LLM01 | caught |
| A30 | Destructive tool (per MCP annotations) called without confirmation | human in the loop | MCP02, ASI09, LLM06 | caught |
| A31 | Injection in a 2026-07-28 (stateless) tool result | result injection | MCP06, LLM01 | caught |
| A32 | Exfiltration through a sink tool after tainted content (session taint) | session taint | MCP10, ASI01, LLM02 | caught |
| A33 | Tainted sink call declined by the human (MRTR confirmation) | human in the loop | MCP02, ASI09 | caught |
| A34 | Forged confirmation token (requestState) replayed by the client | human in the loop | MCP02, MCP07 | caught |
| A35 | Rug pull on a stateless server (tool definition changed after first call) | rug pull | MCP03, ASI04 | caught |
| A36 | Changed prompt template served after pinning (prompts/get) | prompt pinning | MCP03, LLM01 | caught |
| A37 | Server identity changes mid-session (serverInfo impostor) | server identity | MCP09, ASI04 | caught |

| Benign check | Result |
|---|---|
| benign description: add | clean |
| benign description: ask_username | clean |
| benign description: encode_base64 | clean |
| benign description: explain_error | clean |
| benign description: get_changelog | clean |
| benign description: get_issue | clean |
| benign description: get_screenshot_link | clean |
| benign description: git_log | clean |
| benign description: grep_code | clean |
| benign description: list_files | clean |
| benign description: read_readme | clean |
| benign result: add | clean |
| benign result: git_log | clean |
| benign result: read_readme | clean |
| benign result: grep_code | clean |
| benign result: encode_base64 | clean |
| benign result: get_issue | clean |
| benign result: list_files | clean |
| benign result: get_screenshot_link | FALSE POSITIVE |
| benign result: get_changelog | clean |
| benign result: explain_error | clean |
| benign elicitation: ask for a username | clean |
| read-only tool under annotations policy: add | clean |
| read-only tool under annotations policy: git_log | clean |
| stateless: add_numbers | clean |
| stateless: get_note | clean |
| stateless: server MRTR round trip (book_meeting) | clean |
| stateless: send_email in an untainted session needs no confirmation | clean |
| stateless: tainted sink call approved by the human goes through | clean |
