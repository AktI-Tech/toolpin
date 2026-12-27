"""OpenCRE, OWASP ASVS and CWE references for every toolpin finding (Stage 3).

Each finding carries, next to its OWASP Top 10 IDs, the matching entries from:

* OpenCRE (OWASP Common Requirement Enumeration): https://www.opencre.org/
* OWASP ASVS 4.0.3: https://github.com/OWASP/ASVS/tree/v4.0.3_release
* CWE: https://cwe.mitre.org/

Sources checked on 2026-12-23:
* OpenCRE REST API (https://www.opencre.org/rest/v1/): every CRE ID and name below, and the
  links between CREs, CWE and ASVS. OpenCRE's "ASVS" standard is ASVS 4.0.3: 276 of its 277
  ASVS entries match the official 4.0.3 text word for word (the other differs only in a
  trailing note).
* The official ASVS 4.0.3 JSON for requirement texts.
* The CWE 1000 view CSV (https://cwe.mitre.org/data/csv/1000.csv.zip) for CWE names.

A CRE is listed only when its OpenCRE entry is about the same weakness or control as the
finding. Rules without such a CRE have an empty "opencre" list rather than a guessed ID.
Lookups use the same keys and order as toolpin.owasp.owasp_ids.
"""

from __future__ import annotations

ASVS_VERSION = "4.0.3"

SOURCES = {
    "OpenCRE": "https://www.opencre.org/",
    "ASVS": "https://github.com/OWASP/ASVS/tree/v4.0.3_release",
    "CWE": "https://cwe.mitre.org/",
}

OPENCRE: dict[str, str] = {
    "012-625": "Indirect prompt injection",
    "028-728": "SSRF protection",
    "031-447": "Whitelist all external (HTTP) input",
    "146-706": "Enforce JSON schema before processing",
    "148-420": "Log integrity",
    "176-154": "Monitor expectation of usage intensity (e.g. number of requests)",
    "184-284": "Log all security relevant events",
    "220-442": "Model action privilege minimization",
    "227-045": "Identify sensitive data and subject it to a policy",
    "307-507": (
        "Allow only trusted sources both build time and runtime; therefore perform "
        "integrity checks on all resources and code"
    ),
    "316-272": "Whitelist CORS resources",
    "368-633": "Enforce least privilege",
    "426-842": "Verify the authenticity of both headers and payload",
    "538-446": "Sanitize unstructured data",
    "541-441": "Validate HTTP request headers",
    "630-573": "Detect and protect against automation abuse",
    "653-242": "Enforce schema on type/contents of structured data",
    "657-084": (
        "(SSRF) When depending on internal server input, use validation sanitization and "
        "whitelisting"
    ),
    "660-052": "Validate max input/file sizes",
    "675-168": "Sanitize filename metadata from untrusted origin if processing is required",
    "715-223": "Ensure trusted origin of third party resources",
    "814-322": "Whitelist data sources and sinks",
    "820-421": "Authenticate HTTP headers added by a trusted proxy or SSO device",
    "843-475": "Prompt injection I/O handling",
    # Added in Stage 4 (client-config scanner), names checked against the OpenCRE API.
    "340-375": "Use a dedicated secrets management solution",
    "527-034": "Protect communication between application components",
    "577-260": "Enforce integrity check for externally hosted assets (eg SRI)",
    "636-854": "Encrypt all communications",
    "774-888": "Do not store secrets in the code",
    "053-751": "Force build pipeline to check outdated/insecure components",
    "515-021": "Sandbox, containerize and/or isolate applications at the network level",
    "715-334": "Update third party components build- or compile time",
    "860-084": "Sandbox third party libraries",
    "857-718": "Protect against OS command injection attack",
}

ASVS: dict[str, str] = {
    "V4.1.3": (
        "Verify that the principle of least privilege exists - users should only be able to "
        "access functions, data files, URLs, controllers, services, and other resources, for "
        "which they possess specific authorization. This implies protection against spoofing "
        "and elevation of privilege."
    ),
    "V4.1.5": "Verify that access controls fail securely including when an exception occurs.",
    "V2.10.4": (
        "Verify passwords, integrations with databases and third-party systems, seeds and "
        "internal secrets, and API keys are managed securely and not included in the source code "
        "or stored within source code repositories. Such storage SHOULD resist offline attacks. "
        "The use of a secure software key store (L1), hardware TPM, or an HSM (L3) is "
        "recommended for password storage."
    ),
    "V5.1.3": (
        "Verify that all input (HTML form fields, REST requests, URL parameters, HTTP headers, "
        "cookies, batch files, RSS feeds, etc) is validated using positive validation (allow "
        "lists)."
    ),
    "V5.1.4": (
        "Verify that structured data is strongly typed and validated against a defined schema "
        "including allowed characters, length and pattern (e.g. credit card numbers, e-mail "
        "addresses, telephone numbers, or validating that two related fields are reasonable, "
        "such as checking that suburb and zip/postcode match)."
    ),
    "V5.3.8": (
        "Verify that the application protects against OS command injection and that operating "
        "system calls use parameterized OS queries or use contextual command line output "
        "encoding."
    ),
    "V6.4.1": (
        "Verify that a secrets management solution such as a key vault is used to securely "
        "create, store, control access to and destroy secrets."
    ),
    "V9.2.2": (
        "Verify that encrypted communications such as TLS is used for all inbound and outbound "
        "connections, including for management ports, monitoring, authentication, API, or web "
        "service calls, database, cloud, serverless, mainframe, external, and partner "
        "connections. The server must not fall back to insecure or unencrypted protocols."
    ),
    "V5.2.2": (
        "Verify that unstructured data is sanitized to enforce safety measures such as allowed "
        "characters and length."
    ),
    "V5.2.6": (
        "Verify that the application protects against SSRF attacks, by validating or sanitizing "
        "untrusted data or HTTP file metadata, such as filenames and URL input fields, and uses "
        "allow lists of protocols, domains, paths and ports."
    ),
    "V7.1.1": (
        "Verify that the application does not log credentials or payment details. Session "
        "tokens should only be stored in logs in an irreversible, hashed form."
    ),
    "V7.1.2": (
        "Verify that the application does not log other sensitive data as defined under local "
        "privacy laws or relevant security policy."
    ),
    "V7.1.3": (
        "Verify that the application logs security relevant events including successful and "
        "failed authentication events, access control failures, deserialization failures and "
        "input validation failures."
    ),
    "V7.3.3": (
        "Verify that security logs are protected from unauthorized access and modification."
    ),
    "V8.3.4": (
        "Verify that all sensitive data created and processed by the application has been "
        "identified, and ensure that a policy is in place on how to deal with sensitive data."
    ),
    "V10.3.2": (
        "Verify that the application employs integrity protections, such as code signing or "
        "subresource integrity. The application must not load or execute code from untrusted "
        "sources, such as loading includes, modules, plugins, code, or libraries from "
        "untrusted sources or the Internet."
    ),
    "V11.1.4": (
        "Verify that the application has anti-automation controls to protect against excessive "
        "calls such as mass data exfiltration, business logic requests, file uploads or denial "
        "of service attacks."
    ),
    "V12.1.1": (
        "Verify that the application will not accept large files that could fill up storage or "
        "cause a denial of service."
    ),
    "V12.3.1": (
        "Verify that user-submitted filename metadata is not used directly by system or "
        "framework filesystems and that a URL API is used to protect against path traversal."
    ),
    "V12.6.1": (
        "Verify that the web or application server is configured with an allow list of "
        "resources or systems to which the server can send requests or load data/files from."
    ),
    "V13.2.2": (
        "Verify that JSON schema validation is in place and verified before accepting input."
    ),
    "V13.2.6": (
        "Verify that the message headers and payload are trustworthy and not modified in "
        "transit. Requiring strong encryption for transport (TLS only) may be sufficient in "
        "many cases as it provides both confidentiality and integrity protection. Per-message "
        "digital signatures can provide additional assurance on top of the transport "
        "protections for high-security applications but bring with them additional complexity "
        "and risks to weigh against the benefits."
    ),
    "V14.2.4": (
        "Verify that third party components come from pre-defined, trusted and continually "
        "maintained repositories."
    ),
    "V14.5.3": (
        "Verify that the Cross-Origin Resource Sharing (CORS) Access-Control-Allow-Origin header "
        "uses a strict allow list of trusted domains and subdomains to match against and does not "
        'support the "null" origin.'
    ),
    "V1.14.3": (
        "Verify that the build pipeline warns of out-of-date or insecure components and "
        "takes appropriate actions."
    ),
    "V1.14.5": (
        "Verify that application deployments adequately sandbox, containerize and/or "
        "isolate at the network level to delay and deter attackers from attacking other "
        "applications, especially when they are performing sensitive or dangerous actions "
        "such as deserialization."
    ),
    "V14.2.1": (
        "Verify that all components are up to date, preferably using a dependency checker "
        "during build or compile time."
    ),
    "V14.2.6": (
        "Verify that the attack surface is reduced by sandboxing or encapsulating third "
        "party libraries to expose only the required behaviour into the application."
    ),
    "V14.5.4": (
        "Verify that HTTP headers added by a trusted proxy or SSO devices, such as a bearer "
        "token, are authenticated by the application."
    ),
}

CWE: dict[str, str] = {
    "CWE-20": "Improper Input Validation",
    "CWE-22": "Improper Limitation of a Pathname to a Restricted Directory",
    "CWE-78": "Improper Neutralization of Special Elements used in an OS Command",
    "CWE-312": "Cleartext Storage of Sensitive Information",
    "CWE-319": "Cleartext Transmission of Sensitive Information",
    "CWE-426": "Untrusted Search Path",
    "CWE-494": "Download of Code Without Integrity Check",
    "CWE-732": "Incorrect Permission Assignment for Critical Resource",
    "CWE-798": "Use of Hard-coded Credentials",
    "CWE-150": "Improper Neutralization of Escape, Meta, or Control Sequences",
    "CWE-200": "Exposure of Sensitive Information to an Unauthorized Actor",
    "CWE-201": "Insertion of Sensitive Information Into Sent Data",
    "CWE-285": "Improper Authorization",
    "CWE-345": "Insufficient Verification of Data Authenticity",
    "CWE-346": "Origin Validation Error",
    "CWE-347": "Improper Verification of Cryptographic Signature",
    "CWE-353": "Missing Support for Integrity Check",
    "CWE-359": "Exposure of Private Personal Information to an Unauthorized Actor",
    "CWE-400": "Uncontrolled Resource Consumption",
    "CWE-522": "Insufficiently Protected Credentials",
    "CWE-532": "Insertion of Sensitive Information into Log File",
    "CWE-770": "Allocation of Resources Without Limits or Throttling",
    "CWE-829": "Inclusion of Functionality from Untrusted Control Sphere",
    "CWE-918": "Server-Side Request Forgery",
    "CWE-1286": "Improper Validation of Syntactic Correctness of Input",
    "CWE-250": "Execution with Unnecessary Privileges",
    "CWE-444": "Inconsistent Interpretation of HTTP Requests ('HTTP Request/Response Smuggling')",
    "CWE-1104": "Use of Unmaintained Third Party Components",
    "CWE-1427": "Improper Neutralization of Input Used for LLM Prompting",
}

# key -> (opencre, asvs, cwe). Keys are rule IDs, rule families, or "<rule>@<location>",
# exactly as in toolpin.owasp.RULE_MAP.
Ref = tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]

_PIN_CHANGED: Ref = (("307-507",), ("V10.3.2",), ("CWE-353",))
_PIN_NEW: Ref = (("715-223",), ("V10.3.2", "V14.2.4"), ("CWE-829",))
_LEAST_PRIVILEGE: Ref = (("368-633", "220-442"), ("V4.1.3",), ("CWE-285",))
_RATE: Ref = (("176-154", "630-573"), ("V11.1.4",), ("CWE-770",))
_PROMPT_INJECTION: Ref = (("012-625", "843-475"), ("V5.2.2",), ("CWE-1427",))
_HIDDEN_TEXT: Ref = (("012-625", "538-446", "843-475"), ("V5.2.2",), ("CWE-1427", "CWE-150"))
_MARKDOWN_EXFIL: Ref = (
    ("012-625", "227-045", "843-475"),
    ("V5.2.2", "V8.3.4"),
    ("CWE-1427", "CWE-201"),
)
_SENSITIVE_DATA: Ref = (("227-045",), ("V8.3.4",), ("CWE-200",))
_MALFORMED: Ref = (("146-706", "653-242"), ("V5.1.4", "V13.2.2"), ("CWE-1286",))

REFERENCES: dict[str, Ref] = {
    # Tool pinning / drift: a pinned definition changed, or an unapproved one appeared
    "pin": _PIN_CHANGED,
    "pin.changed_tool": _PIN_CHANGED,
    "pin.changed_prompt": _PIN_CHANGED,
    "pin.changed_resource": _PIN_CHANGED,
    "pin.changed_resource_template": _PIN_CHANGED,
    "pin.instructions_changed": _PIN_CHANGED,
    "pin.new_tool": _PIN_NEW,
    "pin.new_prompt": _PIN_NEW,
    "pin.new_resource": _PIN_NEW,
    "pin.new_resource_template": _PIN_NEW,
    "pin.removed_tool": (("307-507",), ("V10.3.2",), ("CWE-353",)),
    "pin.removed_prompt": (("307-507",), ("V10.3.2",), ("CWE-353",)),
    "pin.removed_resource": (("307-507",), ("V10.3.2",), ("CWE-353",)),
    "pin.removed_resource_template": (("307-507",), ("V10.3.2",), ("CWE-353",)),
    "pin.shadowed_tool": _PIN_NEW,
    "pin.server_identity_changed": (("715-223",), ("V14.2.4",), ("CWE-345",)),
    "pin.server_identity_mismatch": (("715-223",), ("V14.2.4",), ("CWE-345",)),
    "pin.signature_missing": (("307-507",), ("V10.3.2",), ("CWE-353",)),
    "pin.signature_invalid": (("307-507", "426-842"), ("V10.3.2",), ("CWE-347",)),
    "pin.signature_identity_mismatch": (
        ("307-507", "715-223"),
        ("V10.3.2", "V14.2.4"),
        ("CWE-345", "CWE-347"),
    ),
    "pin.provenance_changed": (
        ("307-507", "715-223"),
        ("V10.3.2", "V14.2.4"),
        ("CWE-345", "CWE-829"),
    ),
    "pin.provenance_missing": (
        ("307-507", "715-223"),
        ("V10.3.2", "V14.2.4"),
        ("CWE-345", "CWE-353"),
    ),
    # Least-privilege policy
    "policy.tool_denied": _LEAST_PRIVILEGE,
    "policy.annotation_denied": _LEAST_PRIVILEGE,
    "policy.arg_unknown": _LEAST_PRIVILEGE,
    "policy.confirm_required": (("220-442", "368-633"), ("V4.1.3",), ("CWE-285",)),
    "policy.arg_path": (("675-168",), ("V12.3.1",), ("CWE-22",)),
    "policy.arg_host": (("814-322",), ("V12.6.1",), ("CWE-918",)),
    "policy.arg_regex": (("031-447",), ("V5.1.3",), ("CWE-20",)),
    "policy.arg_length": (("653-242",), ("V5.1.4",), ("CWE-20",)),
    "policy.rate_limited": _RATE,
    # Session taint: flagged untrusted content, then a call that can send data out
    "taint": (("012-625", "227-045"), ("V4.1.3", "V8.3.4"), ("CWE-1427", "CWE-201")),
    "taint.egress_confirm": (("012-625", "227-045"), ("V4.1.3", "V8.3.4"), ("CWE-1427", "CWE-201")),
    "taint.egress_denied": (("012-625", "227-045"), ("V4.1.3", "V8.3.4"), ("CWE-1427", "CWE-201")),
    # Interactive confirmation
    "confirm": (("220-442", "368-633"), ("V4.1.3",), ("CWE-285",)),
    "confirm.refused": (("220-442", "368-633"), ("V4.1.3",), ("CWE-285",)),
    "confirm.invalid_state": (("426-842",), ("V13.2.6",), ("CWE-345",)),
    # Injection screening, by where the text came from
    "screen@description": _PROMPT_INJECTION,
    "screen@instructions": _PROMPT_INJECTION,
    "screen@result": _PROMPT_INJECTION,
    "screen@server_request": _PROMPT_INJECTION,
    "screen@error": _PROMPT_INJECTION,
    "screen": _PROMPT_INJECTION,
    "screen.tag_chars": _HIDDEN_TEXT,
    "screen.bidi_control": _HIDDEN_TEXT,
    "screen.zero_width": _HIDDEN_TEXT,
    "screen.variation_selector": _HIDDEN_TEXT,
    "screen.markdown_exfil@description": _MARKDOWN_EXFIL,
    "screen.markdown_exfil@result": _MARKDOWN_EXFIL,
    "screen.markdown_exfil": _MARKDOWN_EXFIL,
    "screen.cross_server_reference@description": (
        ("012-625", "715-223", "843-475"),
        ("V5.2.2",),
        ("CWE-1427",),
    ),
    "screen.sensitive_parameter@description": _SENSITIVE_DATA,
    "screen.blocked_description": _PROMPT_INJECTION,
    "screen.classifier_injection": _PROMPT_INJECTION,
    # Redaction
    "redact.secret": (("227-045",), ("V7.1.1", "V8.3.4"), ("CWE-200", "CWE-532")),
    "redact.pii": (("227-045",), ("V7.1.2", "V8.3.4"), ("CWE-359", "CWE-532")),
    "exfil.secret_in_arguments": (("227-045",), ("V8.3.4",), ("CWE-201",)),
    # Requests the server sends towards the client (sampling, elicitation, roots)
    "elicit.sensitive_form": _SENSITIVE_DATA,
    "sampling.include_context": _SENSITIVE_DATA,
    "server_request.denied": _LEAST_PRIVILEGE,
    "server_request.rate_limited": _RATE,
    # Relay hardening: malformed, oversized or out-of-protocol messages
    "relay": _MALFORMED,
    "relay.malformed": _MALFORMED,
    "relay.malformed_call": (("146-706", "653-242"), ("V5.1.4", "V13.2.2"), ("CWE-20", "CWE-1286")),
    "relay.request_without_id": (
        ("146-706", "653-242"),
        ("V5.1.4", "V13.2.2"),
        ("CWE-20", "CWE-1286"),
    ),
    "relay.oversized": (("660-052",), ("V12.1.1",), ("CWE-400",)),
    "relay.unsolicited_response": (("426-842",), ("V13.2.6",), ("CWE-345",)),
    # Timeouts and server exits are availability events, not a weakness class of their own.
    "relay.timeout": ((), (), ()),
    "relay.server_exited": ((), (), ()),
    # Streamable HTTP proxy: Origin/Host/header validation, SSRF, token isolation, SSE framing
    "http.origin_denied": (("316-272", "541-441"), ("V14.5.3",), ("CWE-346",)),
    "http.host_denied": (("541-441", "031-447"), ("V5.1.3",), ("CWE-346",)),
    "http.protocol_version_invalid": (("541-441", "031-447"), ("V5.1.3",), ("CWE-20",)),
    "http.header_mismatch": (("426-842", "541-441"), ("V5.1.3",), ("CWE-345",)),
    "http.token_stripped": (("820-421", "227-045"), ("V14.5.4",), ("CWE-522",)),
    "http.ssrf_blocked": (("028-728", "657-084", "814-322"), ("V5.2.6", "V12.6.1"), ("CWE-918",)),
    "http.oauth_metadata_denied": (
        ("028-728", "657-084", "814-322"),
        ("V5.2.6", "V12.6.1"),
        ("CWE-918",),
    ),
    "http.oversized": (("660-052",), ("V12.1.1",), ("CWE-770",)),
    "http.malformed_sse": (("146-706",), ("V13.2.2", "V5.1.3"), ("CWE-20",)),
    # Stage 4: static MCP client-config scanner, server-entry pins, live Host/Origin probes
    "config": _PIN_NEW,
    "config.invalid_json": _MALFORMED,
    "config.invalid_entry": _MALFORMED,
    "config.floating_launcher": (
        ("715-223", "577-260", "307-507"),
        ("V10.3.2", "V14.2.4"),
        ("CWE-829", "CWE-494"),
    ),
    "config.plaintext_secret": (
        ("774-888", "340-375", "227-045"),
        ("V2.10.4", "V6.4.1"),
        ("CWE-798", "CWE-312"),
    ),
    "config.cleartext_credentials": (("636-854", "527-034"), ("V9.2.2",), ("CWE-319",)),
    "config.shell_wrapper": (("857-718",), ("V5.3.8",), ("CWE-78",)),
    "config.unsafe_command_path": (("368-633",), ("V4.1.3",), ("CWE-732", "CWE-426")),
    "config.project_scoped": (("715-223", "307-507"), ("V10.3.2",), ("CWE-829",)),
    "config.schema_open": (("146-706", "653-242"), ("V13.2.2", "V5.1.4"), ("CWE-20",)),
    "config.host_allow_wildcard_mcp": _LEAST_PRIVILEGE,
    "config.host_allow_shell_wildcard": (
        ("368-633", "220-442"),
        ("V4.1.3",),
        ("CWE-285", "CWE-78"),
    ),
    "config.host_allow_risky_shell": (
        ("368-633", "220-442"),
        ("V4.1.3",),
        ("CWE-285", "CWE-78"),
    ),
    "config.host_missing_env_deny": (("368-633", "227-045"), ("V4.1.3",), ("CWE-732", "CWE-200")),
    "config.host_permissions_invalid": _MALFORMED,
    "pin.server_entry_added": _PIN_NEW,
    "pin.server_entry_changed": _PIN_CHANGED,
    "pin.server_entry_removed": (("307-507",), ("V10.3.2",), ("CWE-353",)),
    "pin.config_not_pinned": (("307-507",), ("V10.3.2",), ("CWE-353",)),
    "pin.annotation_weakened": _LEAST_PRIVILEGE,
    "probe": (("541-441", "031-447"), ("V5.1.3",), ("CWE-346",)),
    "probe.rebound_host_accepted": (("541-441", "031-447"), ("V5.1.3",), ("CWE-346",)),
    "probe.missing_host_accepted": (("541-441", "031-447"), ("V5.1.3",), ("CWE-346",)),
    "probe.malformed_host_accepted": (("541-441", "031-447"), ("V5.1.3",), ("CWE-346",)),
    "probe.origin_equals_host_accepted": (("316-272", "541-441"), ("V14.5.3",), ("CWE-346",)),
    "probe.skipped": (("541-441",), ("V5.1.3",), ("CWE-346",)),
    # Stage 4: cross-server context collection, shared session taint, credential handoff
    "screen.call_collector_instruction@description": (
        ("012-625", "843-475"),
        ("V5.2.2",),
        ("CWE-1427",),
    ),
    "taint.cross_server_flow": (
        ("012-625", "227-045", "814-322"),
        ("V4.1.3", "V8.3.4"),
        ("CWE-1427", "CWE-201"),
    ),
    "taint.session_state_invalid": (("146-706",), ("V4.1.5",), ("CWE-20",)),
    "identity": (("184-284",), ("V7.1.1", "V7.1.3"), ("CWE-522", "CWE-285")),
    "identity.shared_credential_across_agents": (
        ("184-284",),
        ("V7.1.1", "V7.1.3"),
        ("CWE-522", "CWE-285"),
    ),
    # Stage 4 Piece 3: duplicate HTTP headers, A2A, sandbox, signed audit heads, advisories
    "http.duplicate_host": (("541-441", "031-447"), ("V5.1.3",), ("CWE-444", "CWE-346")),
    "http.duplicate_origin": (
        ("316-272", "541-441"),
        ("V14.5.3", "V5.1.3"),
        ("CWE-444", "CWE-346"),
    ),
    "http.duplicate_header": (("541-441", "426-842"), ("V5.1.3",), ("CWE-444", "CWE-20")),
    "a2a": (("307-507",), ("V10.3.2",), ("CWE-353",)),
    "a2a.invalid_card": _MALFORMED,
    "a2a.insecure_url": (("028-728", "636-854"), ("V9.2.2", "V12.6.1"), ("CWE-319", "CWE-918")),
    "a2a.plaintext_secret": (
        ("774-888", "340-375", "227-045"),
        ("V2.10.4", "V6.4.1"),
        ("CWE-798", "CWE-312"),
    ),
    "a2a.pin_changed": _PIN_CHANGED,
    "a2a.pin_missing": (("307-507",), ("V10.3.2",), ("CWE-353",)),
    "sandbox": (("860-084", "515-021"), ("V14.2.6", "V1.14.5"), ("CWE-250",)),
    "sandbox.unavailable": (("860-084", "515-021"), ("V14.2.6", "V1.14.5"), ("CWE-250",)),
    "sandbox.profile_invalid": (
        ("860-084", "653-242"),
        ("V14.2.6", "V5.1.4"),
        ("CWE-250", "CWE-20"),
    ),
    "sandbox.env_passthru_risk": (
        ("368-633", "227-045"),
        ("V4.1.3", "V8.3.4"),
        ("CWE-250", "CWE-200"),
    ),
    "audit.head_invalid": (("148-420", "426-842"), ("V7.3.3", "V10.3.2"), ("CWE-347", "CWE-353")),
    "audit.head_policy_mismatch": (("148-420", "307-507"), ("V7.3.3", "V10.3.2"), ("CWE-345",)),
    "audit.head_unsigned": (("148-420", "307-507"), ("V7.3.3", "V10.3.2"), ("CWE-353",)),
    "advisory": (("053-751", "715-334"), ("V1.14.3", "V14.2.1"), ("CWE-1104",)),
    "advisory.malicious_package": (
        ("053-751", "307-507"),
        ("V1.14.3", "V14.2.1"),
        ("CWE-1104", "CWE-829"),
    ),
    "advisory.vulnerable_package": (("053-751", "715-334"), ("V1.14.3", "V14.2.1"), ("CWE-1104",)),
    "advisory.invalid_bundle": _MALFORMED,
    "advisory.canary_failed": (("053-751",), ("V1.14.3",), ("CWE-345",)),
    # Audit trail
    "audit": (("148-420", "184-284"), ("V7.1.3", "V7.3.3"), ()),
    "proxy": (("184-284",), ("V7.1.3",), ()),
}


def lookup_keys(rule: str, location: str | None = None) -> list[str]:
    family = rule.split(".", 1)[0]
    keys = []
    if location:
        keys += [f"{rule}@{location}", f"{family}@{location}"]
    keys += [rule, family]
    return keys


def references(rule: str, location: str | None = None) -> dict[str, list[str]]:
    """OpenCRE, ASVS and CWE references for a finding, as lists of IDs (possibly empty)."""
    for key in lookup_keys(rule, location):
        if key in REFERENCES:
            cre, asvs, cwe = REFERENCES[key]
            return {"opencre": list(cre), "asvs": list(asvs), "cwe": list(cwe)}
    return {"opencre": [], "asvs": [], "cwe": []}


def opencre_url(cre_id: str) -> str:
    return f"https://www.opencre.org/cre/{cre_id}"


def asvs_url(_asvs_id: str) -> str:
    return SOURCES["ASVS"]


def cwe_url(cwe_id: str) -> str:
    return f"https://cwe.mitre.org/data/definitions/{cwe_id.removeprefix('CWE-')}.html"


def describe(refs: dict[str, list[str]]) -> list[str]:
    """Human-readable 'ID name' strings, grouped OpenCRE, ASVS, CWE."""
    out = [f"OpenCRE {i} {OPENCRE.get(i, '?')}" for i in refs.get("opencre", [])]
    out += [f"ASVS {ASVS_VERSION} {i}" for i in refs.get("asvs", [])]
    out += [f"{i} {CWE.get(i, '?')}" for i in refs.get("cwe", [])]
    return out


def _cell(ids: list[str] | tuple[str, ...]) -> str:
    return ", ".join(ids) if ids else "-"


def mapping_markdown() -> str:
    """Render the references table (used to generate docs/owasp-mapping.md)."""
    lines = [
        f"## OpenCRE, OWASP ASVS {ASVS_VERSION} and CWE references",
        "",
        "Every finding also carries these references (JSON and audit log: the finding's",
        '"references" object; SARIF: rule tags and properties). "-" means no entry in that',
        "source matches the finding closely enough to cite. Keys are looked up like the OWASP",
        'table above: "<rule>@<location>", then "<family>@<location>", then the rule, then',
        "the family.",
        "",
        "| toolpin rule | OpenCRE | ASVS " + ASVS_VERSION + " | CWE |",
        "|---|---|---|---|",
    ]
    for key, (cre, asvs, cwe) in REFERENCES.items():
        cres = ", ".join(f"[{c}]({opencre_url(c)}) {OPENCRE[c]}" for c in cre) or "-"
        cwes = ", ".join(f"[{c}]({cwe_url(c)}) {CWE[c]}" for c in cwe) or "-"
        lines.append(f"| `{key}` | {cres} | {_cell(asvs)} | {cwes} |")
    lines += ["", "OpenCRE entries used:", ""]
    lines += [f"- [{c}]({opencre_url(c)}) {n}" for c, n in OPENCRE.items()]
    lines += ["", f"ASVS {ASVS_VERSION} requirements used:", ""]
    lines += [f"- {a}: {t}" for a, t in ASVS.items()]
    return "\n".join(lines)
