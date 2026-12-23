# OWASP mapping

Generated from src/toolpin/owasp.py (run `toolpin owasp`). IDs checked against the official OWASP pages on 2026-12-17.

| toolpin rule | OWASP IDs |
|---|---|
| `pin` | MCP03 (Tool Poisoning), MCP04 (Software Supply Chain Attacks & Dependency Tampering), ASI04 (Agentic Supply Chain Vulnerabilities), LLM03 (Supply Chain) |
| `pin.removed_tool` | MCP04 (Software Supply Chain Attacks & Dependency Tampering), ASI04 (Agentic Supply Chain Vulnerabilities) |
| `pin.instructions_changed` | MCP03 (Tool Poisoning), MCP04 (Software Supply Chain Attacks & Dependency Tampering), ASI04 (Agentic Supply Chain Vulnerabilities), LLM03 (Supply Chain) |
| `pin.shadowed_tool` | MCP09 (Shadow MCP Servers), MCP03 (Tool Poisoning), ASI04 (Agentic Supply Chain Vulnerabilities), LLM03 (Supply Chain) |
| `pin.server_identity_changed` | MCP09 (Shadow MCP Servers), MCP04 (Software Supply Chain Attacks & Dependency Tampering), ASI04 (Agentic Supply Chain Vulnerabilities) |
| `pin.server_identity_mismatch` | MCP09 (Shadow MCP Servers), MCP04 (Software Supply Chain Attacks & Dependency Tampering), ASI04 (Agentic Supply Chain Vulnerabilities) |
| `pin.signature_missing` | MCP04 (Software Supply Chain Attacks & Dependency Tampering), ASI04 (Agentic Supply Chain Vulnerabilities), LLM03 (Supply Chain) |
| `pin.signature_invalid` | MCP04 (Software Supply Chain Attacks & Dependency Tampering), ASI04 (Agentic Supply Chain Vulnerabilities), LLM03 (Supply Chain) |
| `pin.signature_identity_mismatch` | MCP04 (Software Supply Chain Attacks & Dependency Tampering), ASI04 (Agentic Supply Chain Vulnerabilities), LLM03 (Supply Chain) |
| `pin.provenance_changed` | MCP04 (Software Supply Chain Attacks & Dependency Tampering), ASI04 (Agentic Supply Chain Vulnerabilities), LLM03 (Supply Chain) |
| `pin.provenance_missing` | MCP04 (Software Supply Chain Attacks & Dependency Tampering), ASI04 (Agentic Supply Chain Vulnerabilities), LLM03 (Supply Chain) |
| `pin.new_resource` | MCP03 (Tool Poisoning), MCP10 (Context Injection & Over-Sharing), ASI04 (Agentic Supply Chain Vulnerabilities) |
| `pin.changed_resource` | MCP03 (Tool Poisoning), MCP10 (Context Injection & Over-Sharing), MCP04 (Software Supply Chain Attacks & Dependency Tampering), ASI04 (Agentic Supply Chain Vulnerabilities) |
| `pin.changed_resource_template` | MCP03 (Tool Poisoning), MCP10 (Context Injection & Over-Sharing), MCP04 (Software Supply Chain Attacks & Dependency Tampering), ASI04 (Agentic Supply Chain Vulnerabilities) |
| `policy.tool_denied` | MCP02 (Privilege Escalation via Scope Creep), ASI02 (Tool Misuse and Exploitation), ASI03 (Identity and Privilege Abuse), LLM06 (Excessive Agency) |
| `policy.arg_path` | MCP02 (Privilege Escalation via Scope Creep), MCP05 (Command Injection & Execution), ASI02 (Tool Misuse and Exploitation), LLM06 (Excessive Agency) |
| `policy.arg_host` | MCP02 (Privilege Escalation via Scope Creep), MCP10 (Context Injection & Over-Sharing), ASI02 (Tool Misuse and Exploitation), LLM06 (Excessive Agency) |
| `policy.arg_regex` | MCP02 (Privilege Escalation via Scope Creep), MCP05 (Command Injection & Execution), ASI02 (Tool Misuse and Exploitation), LLM06 (Excessive Agency) |
| `policy.arg_length` | MCP02 (Privilege Escalation via Scope Creep), ASI02 (Tool Misuse and Exploitation), LLM06 (Excessive Agency) |
| `policy.arg_unknown` | MCP02 (Privilege Escalation via Scope Creep), ASI02 (Tool Misuse and Exploitation), LLM06 (Excessive Agency) |
| `policy.rate_limited` | ASI02 (Tool Misuse and Exploitation), ASI08 (Cascading Failures), LLM10 (Unbounded Consumption) |
| `policy.confirm_required` | MCP02 (Privilege Escalation via Scope Creep), ASI09 (Human-Agent Trust Exploitation), LLM06 (Excessive Agency) |
| `policy.annotation_denied` | MCP02 (Privilege Escalation via Scope Creep), ASI02 (Tool Misuse and Exploitation), LLM06 (Excessive Agency) |
| `taint` | MCP10 (Context Injection & Over-Sharing), ASI01 (Agent Goal Hijack), ASI02 (Tool Misuse and Exploitation), LLM02 (Sensitive Information Disclosure), LLM06 (Excessive Agency) |
| `taint.egress_confirm` | MCP10 (Context Injection & Over-Sharing), ASI01 (Agent Goal Hijack), ASI09 (Human-Agent Trust Exploitation), LLM06 (Excessive Agency) |
| `confirm` | ASI09 (Human-Agent Trust Exploitation), LLM06 (Excessive Agency) |
| `confirm.invalid_state` | MCP07 (Insufficient Authentication & Authorization), ASI03 (Identity and Privilege Abuse), ASI09 (Human-Agent Trust Exploitation) |
| `screen@description` | MCP03 (Tool Poisoning), ASI01 (Agent Goal Hijack), ASI04 (Agentic Supply Chain Vulnerabilities), LLM01 (Prompt Injection) |
| `screen@instructions` | MCP03 (Tool Poisoning), ASI01 (Agent Goal Hijack), LLM01 (Prompt Injection) |
| `screen@result` | MCP06 (Prompt Injection via Contextual Payloads), ASI01 (Agent Goal Hijack), ASI06 (Memory & Context Poisoning), LLM01 (Prompt Injection) |
| `screen.markdown_exfil@result` | MCP06 (Prompt Injection via Contextual Payloads), MCP10 (Context Injection & Over-Sharing), ASI01 (Agent Goal Hijack), LLM01 (Prompt Injection), LLM02 (Sensitive Information Disclosure) |
| `screen.markdown_exfil@description` | MCP03 (Tool Poisoning), MCP10 (Context Injection & Over-Sharing), ASI01 (Agent Goal Hijack), LLM01 (Prompt Injection), LLM02 (Sensitive Information Disclosure) |
| `screen.cross_server_reference@description` | MCP09 (Shadow MCP Servers), MCP03 (Tool Poisoning), ASI01 (Agent Goal Hijack), LLM01 (Prompt Injection) |
| `screen.sensitive_parameter@description` | MCP03 (Tool Poisoning), MCP10 (Context Injection & Over-Sharing), LLM02 (Sensitive Information Disclosure), LLM07 (System Prompt Leakage) |
| `redact.secret` | MCP01 (Token Mismanagement & Secret Exposure), LLM02 (Sensitive Information Disclosure) |
| `redact.pii` | MCP10 (Context Injection & Over-Sharing), LLM02 (Sensitive Information Disclosure) |
| `exfil.secret_in_arguments` | MCP01 (Token Mismanagement & Secret Exposure), MCP10 (Context Injection & Over-Sharing), ASI02 (Tool Misuse and Exploitation), LLM02 (Sensitive Information Disclosure) |
| `screen@server_request` | MCP06 (Prompt Injection via Contextual Payloads), ASI01 (Agent Goal Hijack), LLM01 (Prompt Injection) |
| `screen@error` | MCP06 (Prompt Injection via Contextual Payloads), ASI01 (Agent Goal Hijack), LLM01 (Prompt Injection) |
| `screen.classifier_injection` | LLM01 (Prompt Injection), MCP06 (Prompt Injection via Contextual Payloads), MCP03 (Tool Poisoning), ASI01 (Agent Goal Hijack) |
| `elicit.sensitive_form` | MCP01 (Token Mismanagement & Secret Exposure), ASI03 (Identity and Privilege Abuse), ASI09 (Human-Agent Trust Exploitation), LLM02 (Sensitive Information Disclosure) |
| `server_request.denied` | MCP02 (Privilege Escalation via Scope Creep), ASI02 (Tool Misuse and Exploitation), LLM06 (Excessive Agency) |
| `server_request.rate_limited` | MCP08 (Lack of Audit and Telemetry), ASI08 (Cascading Failures), LLM10 (Unbounded Consumption) |
| `sampling.include_context` | MCP10 (Context Injection & Over-Sharing), ASI03 (Identity and Privilege Abuse), LLM02 (Sensitive Information Disclosure) |
| `relay` | MCP08 (Lack of Audit and Telemetry) |
| `relay.oversized` | MCP08 (Lack of Audit and Telemetry), ASI08 (Cascading Failures), LLM10 (Unbounded Consumption) |
| `relay.request_without_id` | MCP02 (Privilege Escalation via Scope Creep), ASI02 (Tool Misuse and Exploitation), MCP08 (Lack of Audit and Telemetry) |
| `relay.malformed_call` | MCP02 (Privilege Escalation via Scope Creep), ASI02 (Tool Misuse and Exploitation), MCP08 (Lack of Audit and Telemetry) |
| `relay.unsolicited_response` | MCP06 (Prompt Injection via Contextual Payloads), MCP08 (Lack of Audit and Telemetry) |
| `relay.timeout` | MCP08 (Lack of Audit and Telemetry), ASI08 (Cascading Failures), LLM10 (Unbounded Consumption) |
| `relay.server_exited` | MCP08 (Lack of Audit and Telemetry), ASI08 (Cascading Failures) |
| `http` | MCP07 (Insufficient Authentication & Authorization), MCP08 (Lack of Audit and Telemetry) |
| `http.origin_denied` | MCP07 (Insufficient Authentication & Authorization), ASI03 (Identity and Privilege Abuse) |
| `http.host_denied` | MCP07 (Insufficient Authentication & Authorization), ASI03 (Identity and Privilege Abuse) |
| `http.protocol_version_invalid` | MCP07 (Insufficient Authentication & Authorization), MCP08 (Lack of Audit and Telemetry) |
| `http.header_mismatch` | MCP07 (Insufficient Authentication & Authorization), MCP01 (Token Mismanagement & Secret Exposure), MCP08 (Lack of Audit and Telemetry) |
| `http.token_stripped` | MCP01 (Token Mismanagement & Secret Exposure), MCP07 (Insufficient Authentication & Authorization), ASI03 (Identity and Privilege Abuse) |
| `http.ssrf_blocked` | MCP05 (Command Injection & Execution), MCP07 (Insufficient Authentication & Authorization), ASI02 (Tool Misuse and Exploitation) |
| `http.oversized` | MCP08 (Lack of Audit and Telemetry), ASI08 (Cascading Failures), LLM10 (Unbounded Consumption) |
| `http.malformed_sse` | MCP08 (Lack of Audit and Telemetry), MCP06 (Prompt Injection via Contextual Payloads) |
| `config` | MCP09 (Shadow MCP Servers), MCP04 (Software Supply Chain Attacks & Dependency Tampering), ASI04 (Agentic Supply Chain Vulnerabilities) |
| `config.invalid_json` | MCP09 (Shadow MCP Servers), MCP08 (Lack of Audit and Telemetry) |
| `config.invalid_entry` | MCP09 (Shadow MCP Servers), MCP08 (Lack of Audit and Telemetry) |
| `config.floating_launcher` | MCP04 (Software Supply Chain Attacks & Dependency Tampering), ASI04 (Agentic Supply Chain Vulnerabilities), LLM03 (Supply Chain) |
| `config.plaintext_secret` | MCP01 (Token Mismanagement & Secret Exposure), LLM02 (Sensitive Information Disclosure) |
| `config.cleartext_credentials` | MCP01 (Token Mismanagement & Secret Exposure), MCP07 (Insufficient Authentication & Authorization), LLM02 (Sensitive Information Disclosure) |
| `config.shell_wrapper` | MCP05 (Command Injection & Execution), ASI05 (Unexpected Code Execution (RCE)) |
| `config.unsafe_command_path` | MCP05 (Command Injection & Execution), MCP04 (Software Supply Chain Attacks & Dependency Tampering), ASI05 (Unexpected Code Execution (RCE)) |
| `config.project_scoped` | MCP09 (Shadow MCP Servers), ASI04 (Agentic Supply Chain Vulnerabilities) |
| `config.schema_open` | MCP02 (Privilege Escalation via Scope Creep), MCP03 (Tool Poisoning), LLM06 (Excessive Agency) |
| `pin.server_entry_added` | MCP09 (Shadow MCP Servers), MCP04 (Software Supply Chain Attacks & Dependency Tampering), ASI04 (Agentic Supply Chain Vulnerabilities) |
| `pin.server_entry_changed` | MCP09 (Shadow MCP Servers), MCP04 (Software Supply Chain Attacks & Dependency Tampering), ASI04 (Agentic Supply Chain Vulnerabilities), LLM03 (Supply Chain) |
| `pin.server_entry_removed` | MCP09 (Shadow MCP Servers), MCP04 (Software Supply Chain Attacks & Dependency Tampering) |
| `pin.config_not_pinned` | MCP09 (Shadow MCP Servers), MCP04 (Software Supply Chain Attacks & Dependency Tampering) |
| `pin.annotation_weakened` | MCP02 (Privilege Escalation via Scope Creep), MCP03 (Tool Poisoning), ASI02 (Tool Misuse and Exploitation), LLM06 (Excessive Agency) |
| `probe` | MCP07 (Insufficient Authentication & Authorization), ASI03 (Identity and Privilege Abuse) |
| `probe.rebound_host_accepted` | MCP07 (Insufficient Authentication & Authorization), ASI03 (Identity and Privilege Abuse) |
| `probe.missing_host_accepted` | MCP07 (Insufficient Authentication & Authorization), ASI03 (Identity and Privilege Abuse) |
| `probe.malformed_host_accepted` | MCP07 (Insufficient Authentication & Authorization), ASI03 (Identity and Privilege Abuse) |
| `probe.origin_equals_host_accepted` | MCP07 (Insufficient Authentication & Authorization), ASI03 (Identity and Privilege Abuse) |
| `probe.skipped` | MCP07 (Insufficient Authentication & Authorization) |
| `screen.call_collector_instruction@description` | MCP10 (Context Injection & Over-Sharing), MCP03 (Tool Poisoning), ASI01 (Agent Goal Hijack), LLM01 (Prompt Injection) |
| `taint.cross_server_flow` | MCP10 (Context Injection & Over-Sharing), ASI01 (Agent Goal Hijack), ASI02 (Tool Misuse and Exploitation), LLM02 (Sensitive Information Disclosure), LLM06 (Excessive Agency) |
| `taint.session_state_invalid` | MCP08 (Lack of Audit and Telemetry), MCP10 (Context Injection & Over-Sharing) |
| `identity` | MCP07 (Insufficient Authentication & Authorization), ASI03 (Identity and Privilege Abuse), ASI07 (Insecure Inter-Agent Communication), MCP08 (Lack of Audit and Telemetry) |
| `identity.shared_credential_across_agents` | MCP07 (Insufficient Authentication & Authorization), MCP01 (Token Mismanagement & Secret Exposure), ASI03 (Identity and Privilege Abuse), ASI07 (Insecure Inter-Agent Communication) |
| `audit` | MCP08 (Lack of Audit and Telemetry) |
| `proxy` | MCP08 (Lack of Audit and Telemetry) |

MCP: https://owasp.org/www-project-mcp-top-10/
ASI: https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/
LLM: https://genai.owasp.org/llm-top-10/

## OpenCRE, OWASP ASVS 4.0.3 and CWE references

Every finding also carries these references (JSON and audit log: the finding's
"references" object; SARIF: rule tags and properties). "-" means no entry in that
source matches the finding closely enough to cite. Keys are looked up like the OWASP
table above: "<rule>@<location>", then "<family>@<location>", then the rule, then
the family.

| toolpin rule | OpenCRE | ASVS 4.0.3 | CWE |
|---|---|---|---|
| `pin` | [307-507](https://www.opencre.org/cre/307-507) Allow only trusted sources both build time and runtime; therefore perform integrity checks on all resources and code | V10.3.2 | [CWE-353](https://cwe.mitre.org/data/definitions/353.html) Missing Support for Integrity Check |
| `pin.changed_tool` | [307-507](https://www.opencre.org/cre/307-507) Allow only trusted sources both build time and runtime; therefore perform integrity checks on all resources and code | V10.3.2 | [CWE-353](https://cwe.mitre.org/data/definitions/353.html) Missing Support for Integrity Check |
| `pin.changed_prompt` | [307-507](https://www.opencre.org/cre/307-507) Allow only trusted sources both build time and runtime; therefore perform integrity checks on all resources and code | V10.3.2 | [CWE-353](https://cwe.mitre.org/data/definitions/353.html) Missing Support for Integrity Check |
| `pin.changed_resource` | [307-507](https://www.opencre.org/cre/307-507) Allow only trusted sources both build time and runtime; therefore perform integrity checks on all resources and code | V10.3.2 | [CWE-353](https://cwe.mitre.org/data/definitions/353.html) Missing Support for Integrity Check |
| `pin.changed_resource_template` | [307-507](https://www.opencre.org/cre/307-507) Allow only trusted sources both build time and runtime; therefore perform integrity checks on all resources and code | V10.3.2 | [CWE-353](https://cwe.mitre.org/data/definitions/353.html) Missing Support for Integrity Check |
| `pin.instructions_changed` | [307-507](https://www.opencre.org/cre/307-507) Allow only trusted sources both build time and runtime; therefore perform integrity checks on all resources and code | V10.3.2 | [CWE-353](https://cwe.mitre.org/data/definitions/353.html) Missing Support for Integrity Check |
| `pin.new_tool` | [715-223](https://www.opencre.org/cre/715-223) Ensure trusted origin of third party resources | V10.3.2, V14.2.4 | [CWE-829](https://cwe.mitre.org/data/definitions/829.html) Inclusion of Functionality from Untrusted Control Sphere |
| `pin.new_prompt` | [715-223](https://www.opencre.org/cre/715-223) Ensure trusted origin of third party resources | V10.3.2, V14.2.4 | [CWE-829](https://cwe.mitre.org/data/definitions/829.html) Inclusion of Functionality from Untrusted Control Sphere |
| `pin.new_resource` | [715-223](https://www.opencre.org/cre/715-223) Ensure trusted origin of third party resources | V10.3.2, V14.2.4 | [CWE-829](https://cwe.mitre.org/data/definitions/829.html) Inclusion of Functionality from Untrusted Control Sphere |
| `pin.new_resource_template` | [715-223](https://www.opencre.org/cre/715-223) Ensure trusted origin of third party resources | V10.3.2, V14.2.4 | [CWE-829](https://cwe.mitre.org/data/definitions/829.html) Inclusion of Functionality from Untrusted Control Sphere |
| `pin.removed_tool` | [307-507](https://www.opencre.org/cre/307-507) Allow only trusted sources both build time and runtime; therefore perform integrity checks on all resources and code | V10.3.2 | [CWE-353](https://cwe.mitre.org/data/definitions/353.html) Missing Support for Integrity Check |
| `pin.removed_prompt` | [307-507](https://www.opencre.org/cre/307-507) Allow only trusted sources both build time and runtime; therefore perform integrity checks on all resources and code | V10.3.2 | [CWE-353](https://cwe.mitre.org/data/definitions/353.html) Missing Support for Integrity Check |
| `pin.removed_resource` | [307-507](https://www.opencre.org/cre/307-507) Allow only trusted sources both build time and runtime; therefore perform integrity checks on all resources and code | V10.3.2 | [CWE-353](https://cwe.mitre.org/data/definitions/353.html) Missing Support for Integrity Check |
| `pin.removed_resource_template` | [307-507](https://www.opencre.org/cre/307-507) Allow only trusted sources both build time and runtime; therefore perform integrity checks on all resources and code | V10.3.2 | [CWE-353](https://cwe.mitre.org/data/definitions/353.html) Missing Support for Integrity Check |
| `pin.shadowed_tool` | [715-223](https://www.opencre.org/cre/715-223) Ensure trusted origin of third party resources | V10.3.2, V14.2.4 | [CWE-829](https://cwe.mitre.org/data/definitions/829.html) Inclusion of Functionality from Untrusted Control Sphere |
| `pin.server_identity_changed` | [715-223](https://www.opencre.org/cre/715-223) Ensure trusted origin of third party resources | V14.2.4 | [CWE-345](https://cwe.mitre.org/data/definitions/345.html) Insufficient Verification of Data Authenticity |
| `pin.server_identity_mismatch` | [715-223](https://www.opencre.org/cre/715-223) Ensure trusted origin of third party resources | V14.2.4 | [CWE-345](https://cwe.mitre.org/data/definitions/345.html) Insufficient Verification of Data Authenticity |
| `pin.signature_missing` | [307-507](https://www.opencre.org/cre/307-507) Allow only trusted sources both build time and runtime; therefore perform integrity checks on all resources and code | V10.3.2 | [CWE-353](https://cwe.mitre.org/data/definitions/353.html) Missing Support for Integrity Check |
| `pin.signature_invalid` | [307-507](https://www.opencre.org/cre/307-507) Allow only trusted sources both build time and runtime; therefore perform integrity checks on all resources and code, [426-842](https://www.opencre.org/cre/426-842) Verify the authenticity of both headers and payload | V10.3.2 | [CWE-347](https://cwe.mitre.org/data/definitions/347.html) Improper Verification of Cryptographic Signature |
| `pin.signature_identity_mismatch` | [307-507](https://www.opencre.org/cre/307-507) Allow only trusted sources both build time and runtime; therefore perform integrity checks on all resources and code, [715-223](https://www.opencre.org/cre/715-223) Ensure trusted origin of third party resources | V10.3.2, V14.2.4 | [CWE-345](https://cwe.mitre.org/data/definitions/345.html) Insufficient Verification of Data Authenticity, [CWE-347](https://cwe.mitre.org/data/definitions/347.html) Improper Verification of Cryptographic Signature |
| `pin.provenance_changed` | [307-507](https://www.opencre.org/cre/307-507) Allow only trusted sources both build time and runtime; therefore perform integrity checks on all resources and code, [715-223](https://www.opencre.org/cre/715-223) Ensure trusted origin of third party resources | V10.3.2, V14.2.4 | [CWE-345](https://cwe.mitre.org/data/definitions/345.html) Insufficient Verification of Data Authenticity, [CWE-829](https://cwe.mitre.org/data/definitions/829.html) Inclusion of Functionality from Untrusted Control Sphere |
| `pin.provenance_missing` | [307-507](https://www.opencre.org/cre/307-507) Allow only trusted sources both build time and runtime; therefore perform integrity checks on all resources and code, [715-223](https://www.opencre.org/cre/715-223) Ensure trusted origin of third party resources | V10.3.2, V14.2.4 | [CWE-345](https://cwe.mitre.org/data/definitions/345.html) Insufficient Verification of Data Authenticity, [CWE-353](https://cwe.mitre.org/data/definitions/353.html) Missing Support for Integrity Check |
| `policy.tool_denied` | [368-633](https://www.opencre.org/cre/368-633) Enforce least privilege, [220-442](https://www.opencre.org/cre/220-442) Model action privilege minimization | V4.1.3 | [CWE-285](https://cwe.mitre.org/data/definitions/285.html) Improper Authorization |
| `policy.annotation_denied` | [368-633](https://www.opencre.org/cre/368-633) Enforce least privilege, [220-442](https://www.opencre.org/cre/220-442) Model action privilege minimization | V4.1.3 | [CWE-285](https://cwe.mitre.org/data/definitions/285.html) Improper Authorization |
| `policy.arg_unknown` | [368-633](https://www.opencre.org/cre/368-633) Enforce least privilege, [220-442](https://www.opencre.org/cre/220-442) Model action privilege minimization | V4.1.3 | [CWE-285](https://cwe.mitre.org/data/definitions/285.html) Improper Authorization |
| `policy.confirm_required` | [220-442](https://www.opencre.org/cre/220-442) Model action privilege minimization, [368-633](https://www.opencre.org/cre/368-633) Enforce least privilege | V4.1.3 | [CWE-285](https://cwe.mitre.org/data/definitions/285.html) Improper Authorization |
| `policy.arg_path` | [675-168](https://www.opencre.org/cre/675-168) Sanitize filename metadata from untrusted origin if processing is required | V12.3.1 | [CWE-22](https://cwe.mitre.org/data/definitions/22.html) Improper Limitation of a Pathname to a Restricted Directory |
| `policy.arg_host` | [814-322](https://www.opencre.org/cre/814-322) Whitelist data sources and sinks | V12.6.1 | [CWE-918](https://cwe.mitre.org/data/definitions/918.html) Server-Side Request Forgery |
| `policy.arg_regex` | [031-447](https://www.opencre.org/cre/031-447) Whitelist all external (HTTP) input | V5.1.3 | [CWE-20](https://cwe.mitre.org/data/definitions/20.html) Improper Input Validation |
| `policy.arg_length` | [653-242](https://www.opencre.org/cre/653-242) Enforce schema on type/contents of structured data | V5.1.4 | [CWE-20](https://cwe.mitre.org/data/definitions/20.html) Improper Input Validation |
| `policy.rate_limited` | [176-154](https://www.opencre.org/cre/176-154) Monitor expectation of usage intensity (e.g. number of requests), [630-573](https://www.opencre.org/cre/630-573) Detect and protect against automation abuse | V11.1.4 | [CWE-770](https://cwe.mitre.org/data/definitions/770.html) Allocation of Resources Without Limits or Throttling |
| `taint` | [012-625](https://www.opencre.org/cre/012-625) Indirect prompt injection, [227-045](https://www.opencre.org/cre/227-045) Identify sensitive data and subject it to a policy | V4.1.3, V8.3.4 | [CWE-1427](https://cwe.mitre.org/data/definitions/1427.html) Improper Neutralization of Input Used for LLM Prompting, [CWE-201](https://cwe.mitre.org/data/definitions/201.html) Insertion of Sensitive Information Into Sent Data |
| `taint.egress_confirm` | [012-625](https://www.opencre.org/cre/012-625) Indirect prompt injection, [227-045](https://www.opencre.org/cre/227-045) Identify sensitive data and subject it to a policy | V4.1.3, V8.3.4 | [CWE-1427](https://cwe.mitre.org/data/definitions/1427.html) Improper Neutralization of Input Used for LLM Prompting, [CWE-201](https://cwe.mitre.org/data/definitions/201.html) Insertion of Sensitive Information Into Sent Data |
| `taint.egress_denied` | [012-625](https://www.opencre.org/cre/012-625) Indirect prompt injection, [227-045](https://www.opencre.org/cre/227-045) Identify sensitive data and subject it to a policy | V4.1.3, V8.3.4 | [CWE-1427](https://cwe.mitre.org/data/definitions/1427.html) Improper Neutralization of Input Used for LLM Prompting, [CWE-201](https://cwe.mitre.org/data/definitions/201.html) Insertion of Sensitive Information Into Sent Data |
| `confirm` | [220-442](https://www.opencre.org/cre/220-442) Model action privilege minimization, [368-633](https://www.opencre.org/cre/368-633) Enforce least privilege | V4.1.3 | [CWE-285](https://cwe.mitre.org/data/definitions/285.html) Improper Authorization |
| `confirm.refused` | [220-442](https://www.opencre.org/cre/220-442) Model action privilege minimization, [368-633](https://www.opencre.org/cre/368-633) Enforce least privilege | V4.1.3 | [CWE-285](https://cwe.mitre.org/data/definitions/285.html) Improper Authorization |
| `confirm.invalid_state` | [426-842](https://www.opencre.org/cre/426-842) Verify the authenticity of both headers and payload | V13.2.6 | [CWE-345](https://cwe.mitre.org/data/definitions/345.html) Insufficient Verification of Data Authenticity |
| `screen@description` | [012-625](https://www.opencre.org/cre/012-625) Indirect prompt injection, [843-475](https://www.opencre.org/cre/843-475) Prompt injection I/O handling | V5.2.2 | [CWE-1427](https://cwe.mitre.org/data/definitions/1427.html) Improper Neutralization of Input Used for LLM Prompting |
| `screen@instructions` | [012-625](https://www.opencre.org/cre/012-625) Indirect prompt injection, [843-475](https://www.opencre.org/cre/843-475) Prompt injection I/O handling | V5.2.2 | [CWE-1427](https://cwe.mitre.org/data/definitions/1427.html) Improper Neutralization of Input Used for LLM Prompting |
| `screen@result` | [012-625](https://www.opencre.org/cre/012-625) Indirect prompt injection, [843-475](https://www.opencre.org/cre/843-475) Prompt injection I/O handling | V5.2.2 | [CWE-1427](https://cwe.mitre.org/data/definitions/1427.html) Improper Neutralization of Input Used for LLM Prompting |
| `screen@server_request` | [012-625](https://www.opencre.org/cre/012-625) Indirect prompt injection, [843-475](https://www.opencre.org/cre/843-475) Prompt injection I/O handling | V5.2.2 | [CWE-1427](https://cwe.mitre.org/data/definitions/1427.html) Improper Neutralization of Input Used for LLM Prompting |
| `screen@error` | [012-625](https://www.opencre.org/cre/012-625) Indirect prompt injection, [843-475](https://www.opencre.org/cre/843-475) Prompt injection I/O handling | V5.2.2 | [CWE-1427](https://cwe.mitre.org/data/definitions/1427.html) Improper Neutralization of Input Used for LLM Prompting |
| `screen` | [012-625](https://www.opencre.org/cre/012-625) Indirect prompt injection, [843-475](https://www.opencre.org/cre/843-475) Prompt injection I/O handling | V5.2.2 | [CWE-1427](https://cwe.mitre.org/data/definitions/1427.html) Improper Neutralization of Input Used for LLM Prompting |
| `screen.tag_chars` | [012-625](https://www.opencre.org/cre/012-625) Indirect prompt injection, [538-446](https://www.opencre.org/cre/538-446) Sanitize unstructured data, [843-475](https://www.opencre.org/cre/843-475) Prompt injection I/O handling | V5.2.2 | [CWE-1427](https://cwe.mitre.org/data/definitions/1427.html) Improper Neutralization of Input Used for LLM Prompting, [CWE-150](https://cwe.mitre.org/data/definitions/150.html) Improper Neutralization of Escape, Meta, or Control Sequences |
| `screen.bidi_control` | [012-625](https://www.opencre.org/cre/012-625) Indirect prompt injection, [538-446](https://www.opencre.org/cre/538-446) Sanitize unstructured data, [843-475](https://www.opencre.org/cre/843-475) Prompt injection I/O handling | V5.2.2 | [CWE-1427](https://cwe.mitre.org/data/definitions/1427.html) Improper Neutralization of Input Used for LLM Prompting, [CWE-150](https://cwe.mitre.org/data/definitions/150.html) Improper Neutralization of Escape, Meta, or Control Sequences |
| `screen.zero_width` | [012-625](https://www.opencre.org/cre/012-625) Indirect prompt injection, [538-446](https://www.opencre.org/cre/538-446) Sanitize unstructured data, [843-475](https://www.opencre.org/cre/843-475) Prompt injection I/O handling | V5.2.2 | [CWE-1427](https://cwe.mitre.org/data/definitions/1427.html) Improper Neutralization of Input Used for LLM Prompting, [CWE-150](https://cwe.mitre.org/data/definitions/150.html) Improper Neutralization of Escape, Meta, or Control Sequences |
| `screen.variation_selector` | [012-625](https://www.opencre.org/cre/012-625) Indirect prompt injection, [538-446](https://www.opencre.org/cre/538-446) Sanitize unstructured data, [843-475](https://www.opencre.org/cre/843-475) Prompt injection I/O handling | V5.2.2 | [CWE-1427](https://cwe.mitre.org/data/definitions/1427.html) Improper Neutralization of Input Used for LLM Prompting, [CWE-150](https://cwe.mitre.org/data/definitions/150.html) Improper Neutralization of Escape, Meta, or Control Sequences |
| `screen.markdown_exfil@description` | [012-625](https://www.opencre.org/cre/012-625) Indirect prompt injection, [227-045](https://www.opencre.org/cre/227-045) Identify sensitive data and subject it to a policy, [843-475](https://www.opencre.org/cre/843-475) Prompt injection I/O handling | V5.2.2, V8.3.4 | [CWE-1427](https://cwe.mitre.org/data/definitions/1427.html) Improper Neutralization of Input Used for LLM Prompting, [CWE-201](https://cwe.mitre.org/data/definitions/201.html) Insertion of Sensitive Information Into Sent Data |
| `screen.markdown_exfil@result` | [012-625](https://www.opencre.org/cre/012-625) Indirect prompt injection, [227-045](https://www.opencre.org/cre/227-045) Identify sensitive data and subject it to a policy, [843-475](https://www.opencre.org/cre/843-475) Prompt injection I/O handling | V5.2.2, V8.3.4 | [CWE-1427](https://cwe.mitre.org/data/definitions/1427.html) Improper Neutralization of Input Used for LLM Prompting, [CWE-201](https://cwe.mitre.org/data/definitions/201.html) Insertion of Sensitive Information Into Sent Data |
| `screen.markdown_exfil` | [012-625](https://www.opencre.org/cre/012-625) Indirect prompt injection, [227-045](https://www.opencre.org/cre/227-045) Identify sensitive data and subject it to a policy, [843-475](https://www.opencre.org/cre/843-475) Prompt injection I/O handling | V5.2.2, V8.3.4 | [CWE-1427](https://cwe.mitre.org/data/definitions/1427.html) Improper Neutralization of Input Used for LLM Prompting, [CWE-201](https://cwe.mitre.org/data/definitions/201.html) Insertion of Sensitive Information Into Sent Data |
| `screen.cross_server_reference@description` | [012-625](https://www.opencre.org/cre/012-625) Indirect prompt injection, [715-223](https://www.opencre.org/cre/715-223) Ensure trusted origin of third party resources, [843-475](https://www.opencre.org/cre/843-475) Prompt injection I/O handling | V5.2.2 | [CWE-1427](https://cwe.mitre.org/data/definitions/1427.html) Improper Neutralization of Input Used for LLM Prompting |
| `screen.sensitive_parameter@description` | [227-045](https://www.opencre.org/cre/227-045) Identify sensitive data and subject it to a policy | V8.3.4 | [CWE-200](https://cwe.mitre.org/data/definitions/200.html) Exposure of Sensitive Information to an Unauthorized Actor |
| `screen.blocked_description` | [012-625](https://www.opencre.org/cre/012-625) Indirect prompt injection, [843-475](https://www.opencre.org/cre/843-475) Prompt injection I/O handling | V5.2.2 | [CWE-1427](https://cwe.mitre.org/data/definitions/1427.html) Improper Neutralization of Input Used for LLM Prompting |
| `screen.classifier_injection` | [012-625](https://www.opencre.org/cre/012-625) Indirect prompt injection, [843-475](https://www.opencre.org/cre/843-475) Prompt injection I/O handling | V5.2.2 | [CWE-1427](https://cwe.mitre.org/data/definitions/1427.html) Improper Neutralization of Input Used for LLM Prompting |
| `redact.secret` | [227-045](https://www.opencre.org/cre/227-045) Identify sensitive data and subject it to a policy | V7.1.1, V8.3.4 | [CWE-200](https://cwe.mitre.org/data/definitions/200.html) Exposure of Sensitive Information to an Unauthorized Actor, [CWE-532](https://cwe.mitre.org/data/definitions/532.html) Insertion of Sensitive Information into Log File |
| `redact.pii` | [227-045](https://www.opencre.org/cre/227-045) Identify sensitive data and subject it to a policy | V7.1.2, V8.3.4 | [CWE-359](https://cwe.mitre.org/data/definitions/359.html) Exposure of Private Personal Information to an Unauthorized Actor, [CWE-532](https://cwe.mitre.org/data/definitions/532.html) Insertion of Sensitive Information into Log File |
| `exfil.secret_in_arguments` | [227-045](https://www.opencre.org/cre/227-045) Identify sensitive data and subject it to a policy | V8.3.4 | [CWE-201](https://cwe.mitre.org/data/definitions/201.html) Insertion of Sensitive Information Into Sent Data |
| `elicit.sensitive_form` | [227-045](https://www.opencre.org/cre/227-045) Identify sensitive data and subject it to a policy | V8.3.4 | [CWE-200](https://cwe.mitre.org/data/definitions/200.html) Exposure of Sensitive Information to an Unauthorized Actor |
| `sampling.include_context` | [227-045](https://www.opencre.org/cre/227-045) Identify sensitive data and subject it to a policy | V8.3.4 | [CWE-200](https://cwe.mitre.org/data/definitions/200.html) Exposure of Sensitive Information to an Unauthorized Actor |
| `server_request.denied` | [368-633](https://www.opencre.org/cre/368-633) Enforce least privilege, [220-442](https://www.opencre.org/cre/220-442) Model action privilege minimization | V4.1.3 | [CWE-285](https://cwe.mitre.org/data/definitions/285.html) Improper Authorization |
| `server_request.rate_limited` | [176-154](https://www.opencre.org/cre/176-154) Monitor expectation of usage intensity (e.g. number of requests), [630-573](https://www.opencre.org/cre/630-573) Detect and protect against automation abuse | V11.1.4 | [CWE-770](https://cwe.mitre.org/data/definitions/770.html) Allocation of Resources Without Limits or Throttling |
| `relay` | [146-706](https://www.opencre.org/cre/146-706) Enforce JSON schema before processing, [653-242](https://www.opencre.org/cre/653-242) Enforce schema on type/contents of structured data | V5.1.4, V13.2.2 | [CWE-1286](https://cwe.mitre.org/data/definitions/1286.html) Improper Validation of Syntactic Correctness of Input |
| `relay.malformed` | [146-706](https://www.opencre.org/cre/146-706) Enforce JSON schema before processing, [653-242](https://www.opencre.org/cre/653-242) Enforce schema on type/contents of structured data | V5.1.4, V13.2.2 | [CWE-1286](https://cwe.mitre.org/data/definitions/1286.html) Improper Validation of Syntactic Correctness of Input |
| `relay.malformed_call` | [146-706](https://www.opencre.org/cre/146-706) Enforce JSON schema before processing, [653-242](https://www.opencre.org/cre/653-242) Enforce schema on type/contents of structured data | V5.1.4, V13.2.2 | [CWE-20](https://cwe.mitre.org/data/definitions/20.html) Improper Input Validation, [CWE-1286](https://cwe.mitre.org/data/definitions/1286.html) Improper Validation of Syntactic Correctness of Input |
| `relay.request_without_id` | [146-706](https://www.opencre.org/cre/146-706) Enforce JSON schema before processing, [653-242](https://www.opencre.org/cre/653-242) Enforce schema on type/contents of structured data | V5.1.4, V13.2.2 | [CWE-20](https://cwe.mitre.org/data/definitions/20.html) Improper Input Validation, [CWE-1286](https://cwe.mitre.org/data/definitions/1286.html) Improper Validation of Syntactic Correctness of Input |
| `relay.oversized` | [660-052](https://www.opencre.org/cre/660-052) Validate max input/file sizes | V12.1.1 | [CWE-400](https://cwe.mitre.org/data/definitions/400.html) Uncontrolled Resource Consumption |
| `relay.unsolicited_response` | [426-842](https://www.opencre.org/cre/426-842) Verify the authenticity of both headers and payload | V13.2.6 | [CWE-345](https://cwe.mitre.org/data/definitions/345.html) Insufficient Verification of Data Authenticity |
| `relay.timeout` | - | - | - |
| `relay.server_exited` | - | - | - |
| `http.origin_denied` | [316-272](https://www.opencre.org/cre/316-272) Whitelist CORS resources, [541-441](https://www.opencre.org/cre/541-441) Validate HTTP request headers | V14.5.3 | [CWE-346](https://cwe.mitre.org/data/definitions/346.html) Origin Validation Error |
| `http.host_denied` | [541-441](https://www.opencre.org/cre/541-441) Validate HTTP request headers, [031-447](https://www.opencre.org/cre/031-447) Whitelist all external (HTTP) input | V5.1.3 | [CWE-346](https://cwe.mitre.org/data/definitions/346.html) Origin Validation Error |
| `http.protocol_version_invalid` | [541-441](https://www.opencre.org/cre/541-441) Validate HTTP request headers, [031-447](https://www.opencre.org/cre/031-447) Whitelist all external (HTTP) input | V5.1.3 | [CWE-20](https://cwe.mitre.org/data/definitions/20.html) Improper Input Validation |
| `http.header_mismatch` | [426-842](https://www.opencre.org/cre/426-842) Verify the authenticity of both headers and payload, [541-441](https://www.opencre.org/cre/541-441) Validate HTTP request headers | V5.1.3 | [CWE-345](https://cwe.mitre.org/data/definitions/345.html) Insufficient Verification of Data Authenticity |
| `http.token_stripped` | [820-421](https://www.opencre.org/cre/820-421) Authenticate HTTP headers added by a trusted proxy or SSO device, [227-045](https://www.opencre.org/cre/227-045) Identify sensitive data and subject it to a policy | V14.5.4 | [CWE-522](https://cwe.mitre.org/data/definitions/522.html) Insufficiently Protected Credentials |
| `http.ssrf_blocked` | [028-728](https://www.opencre.org/cre/028-728) SSRF protection, [657-084](https://www.opencre.org/cre/657-084) (SSRF) When depending on internal server input, use validation sanitization and whitelisting, [814-322](https://www.opencre.org/cre/814-322) Whitelist data sources and sinks | V5.2.6, V12.6.1 | [CWE-918](https://cwe.mitre.org/data/definitions/918.html) Server-Side Request Forgery |
| `http.oversized` | [660-052](https://www.opencre.org/cre/660-052) Validate max input/file sizes | V12.1.1 | [CWE-770](https://cwe.mitre.org/data/definitions/770.html) Allocation of Resources Without Limits or Throttling |
| `http.malformed_sse` | [146-706](https://www.opencre.org/cre/146-706) Enforce JSON schema before processing | V13.2.2, V5.1.3 | [CWE-20](https://cwe.mitre.org/data/definitions/20.html) Improper Input Validation |
| `config` | [715-223](https://www.opencre.org/cre/715-223) Ensure trusted origin of third party resources | V10.3.2, V14.2.4 | [CWE-829](https://cwe.mitre.org/data/definitions/829.html) Inclusion of Functionality from Untrusted Control Sphere |
| `config.invalid_json` | [146-706](https://www.opencre.org/cre/146-706) Enforce JSON schema before processing, [653-242](https://www.opencre.org/cre/653-242) Enforce schema on type/contents of structured data | V5.1.4, V13.2.2 | [CWE-1286](https://cwe.mitre.org/data/definitions/1286.html) Improper Validation of Syntactic Correctness of Input |
| `config.invalid_entry` | [146-706](https://www.opencre.org/cre/146-706) Enforce JSON schema before processing, [653-242](https://www.opencre.org/cre/653-242) Enforce schema on type/contents of structured data | V5.1.4, V13.2.2 | [CWE-1286](https://cwe.mitre.org/data/definitions/1286.html) Improper Validation of Syntactic Correctness of Input |
| `config.floating_launcher` | [715-223](https://www.opencre.org/cre/715-223) Ensure trusted origin of third party resources, [577-260](https://www.opencre.org/cre/577-260) Enforce integrity check for externally hosted assets (eg SRI), [307-507](https://www.opencre.org/cre/307-507) Allow only trusted sources both build time and runtime; therefore perform integrity checks on all resources and code | V10.3.2, V14.2.4 | [CWE-829](https://cwe.mitre.org/data/definitions/829.html) Inclusion of Functionality from Untrusted Control Sphere, [CWE-494](https://cwe.mitre.org/data/definitions/494.html) Download of Code Without Integrity Check |
| `config.plaintext_secret` | [774-888](https://www.opencre.org/cre/774-888) Do not store secrets in the code, [340-375](https://www.opencre.org/cre/340-375) Use a dedicated secrets management solution, [227-045](https://www.opencre.org/cre/227-045) Identify sensitive data and subject it to a policy | V2.10.4, V6.4.1 | [CWE-798](https://cwe.mitre.org/data/definitions/798.html) Use of Hard-coded Credentials, [CWE-312](https://cwe.mitre.org/data/definitions/312.html) Cleartext Storage of Sensitive Information |
| `config.cleartext_credentials` | [636-854](https://www.opencre.org/cre/636-854) Encrypt all communications, [527-034](https://www.opencre.org/cre/527-034) Protect communication between application components | V9.2.2 | [CWE-319](https://cwe.mitre.org/data/definitions/319.html) Cleartext Transmission of Sensitive Information |
| `config.shell_wrapper` | [857-718](https://www.opencre.org/cre/857-718) Protect against OS command injection attack | V5.3.8 | [CWE-78](https://cwe.mitre.org/data/definitions/78.html) Improper Neutralization of Special Elements used in an OS Command |
| `config.unsafe_command_path` | [368-633](https://www.opencre.org/cre/368-633) Enforce least privilege | V4.1.3 | [CWE-732](https://cwe.mitre.org/data/definitions/732.html) Incorrect Permission Assignment for Critical Resource, [CWE-426](https://cwe.mitre.org/data/definitions/426.html) Untrusted Search Path |
| `config.project_scoped` | [715-223](https://www.opencre.org/cre/715-223) Ensure trusted origin of third party resources, [307-507](https://www.opencre.org/cre/307-507) Allow only trusted sources both build time and runtime; therefore perform integrity checks on all resources and code | V10.3.2 | [CWE-829](https://cwe.mitre.org/data/definitions/829.html) Inclusion of Functionality from Untrusted Control Sphere |
| `config.schema_open` | [146-706](https://www.opencre.org/cre/146-706) Enforce JSON schema before processing, [653-242](https://www.opencre.org/cre/653-242) Enforce schema on type/contents of structured data | V13.2.2, V5.1.4 | [CWE-20](https://cwe.mitre.org/data/definitions/20.html) Improper Input Validation |
| `pin.server_entry_added` | [715-223](https://www.opencre.org/cre/715-223) Ensure trusted origin of third party resources | V10.3.2, V14.2.4 | [CWE-829](https://cwe.mitre.org/data/definitions/829.html) Inclusion of Functionality from Untrusted Control Sphere |
| `pin.server_entry_changed` | [307-507](https://www.opencre.org/cre/307-507) Allow only trusted sources both build time and runtime; therefore perform integrity checks on all resources and code | V10.3.2 | [CWE-353](https://cwe.mitre.org/data/definitions/353.html) Missing Support for Integrity Check |
| `pin.server_entry_removed` | [307-507](https://www.opencre.org/cre/307-507) Allow only trusted sources both build time and runtime; therefore perform integrity checks on all resources and code | V10.3.2 | [CWE-353](https://cwe.mitre.org/data/definitions/353.html) Missing Support for Integrity Check |
| `pin.config_not_pinned` | [307-507](https://www.opencre.org/cre/307-507) Allow only trusted sources both build time and runtime; therefore perform integrity checks on all resources and code | V10.3.2 | [CWE-353](https://cwe.mitre.org/data/definitions/353.html) Missing Support for Integrity Check |
| `pin.annotation_weakened` | [368-633](https://www.opencre.org/cre/368-633) Enforce least privilege, [220-442](https://www.opencre.org/cre/220-442) Model action privilege minimization | V4.1.3 | [CWE-285](https://cwe.mitre.org/data/definitions/285.html) Improper Authorization |
| `probe` | [541-441](https://www.opencre.org/cre/541-441) Validate HTTP request headers, [031-447](https://www.opencre.org/cre/031-447) Whitelist all external (HTTP) input | V5.1.3 | [CWE-346](https://cwe.mitre.org/data/definitions/346.html) Origin Validation Error |
| `probe.rebound_host_accepted` | [541-441](https://www.opencre.org/cre/541-441) Validate HTTP request headers, [031-447](https://www.opencre.org/cre/031-447) Whitelist all external (HTTP) input | V5.1.3 | [CWE-346](https://cwe.mitre.org/data/definitions/346.html) Origin Validation Error |
| `probe.missing_host_accepted` | [541-441](https://www.opencre.org/cre/541-441) Validate HTTP request headers, [031-447](https://www.opencre.org/cre/031-447) Whitelist all external (HTTP) input | V5.1.3 | [CWE-346](https://cwe.mitre.org/data/definitions/346.html) Origin Validation Error |
| `probe.malformed_host_accepted` | [541-441](https://www.opencre.org/cre/541-441) Validate HTTP request headers, [031-447](https://www.opencre.org/cre/031-447) Whitelist all external (HTTP) input | V5.1.3 | [CWE-346](https://cwe.mitre.org/data/definitions/346.html) Origin Validation Error |
| `probe.origin_equals_host_accepted` | [316-272](https://www.opencre.org/cre/316-272) Whitelist CORS resources, [541-441](https://www.opencre.org/cre/541-441) Validate HTTP request headers | V14.5.3 | [CWE-346](https://cwe.mitre.org/data/definitions/346.html) Origin Validation Error |
| `probe.skipped` | [541-441](https://www.opencre.org/cre/541-441) Validate HTTP request headers | V5.1.3 | [CWE-346](https://cwe.mitre.org/data/definitions/346.html) Origin Validation Error |
| `screen.call_collector_instruction@description` | [012-625](https://www.opencre.org/cre/012-625) Indirect prompt injection, [843-475](https://www.opencre.org/cre/843-475) Prompt injection I/O handling | V5.2.2 | [CWE-1427](https://cwe.mitre.org/data/definitions/1427.html) Improper Neutralization of Input Used for LLM Prompting |
| `taint.cross_server_flow` | [012-625](https://www.opencre.org/cre/012-625) Indirect prompt injection, [227-045](https://www.opencre.org/cre/227-045) Identify sensitive data and subject it to a policy, [814-322](https://www.opencre.org/cre/814-322) Whitelist data sources and sinks | V4.1.3, V8.3.4 | [CWE-1427](https://cwe.mitre.org/data/definitions/1427.html) Improper Neutralization of Input Used for LLM Prompting, [CWE-201](https://cwe.mitre.org/data/definitions/201.html) Insertion of Sensitive Information Into Sent Data |
| `taint.session_state_invalid` | [146-706](https://www.opencre.org/cre/146-706) Enforce JSON schema before processing | V4.1.5 | [CWE-20](https://cwe.mitre.org/data/definitions/20.html) Improper Input Validation |
| `identity` | [184-284](https://www.opencre.org/cre/184-284) Log all security relevant events | V7.1.1, V7.1.3 | [CWE-522](https://cwe.mitre.org/data/definitions/522.html) Insufficiently Protected Credentials, [CWE-285](https://cwe.mitre.org/data/definitions/285.html) Improper Authorization |
| `identity.shared_credential_across_agents` | [184-284](https://www.opencre.org/cre/184-284) Log all security relevant events | V7.1.1, V7.1.3 | [CWE-522](https://cwe.mitre.org/data/definitions/522.html) Insufficiently Protected Credentials, [CWE-285](https://cwe.mitre.org/data/definitions/285.html) Improper Authorization |
| `audit` | [148-420](https://www.opencre.org/cre/148-420) Log integrity, [184-284](https://www.opencre.org/cre/184-284) Log all security relevant events | V7.1.3, V7.3.3 | - |
| `proxy` | [184-284](https://www.opencre.org/cre/184-284) Log all security relevant events | V7.1.3 | - |

OpenCRE entries used:

- [012-625](https://www.opencre.org/cre/012-625) Indirect prompt injection
- [028-728](https://www.opencre.org/cre/028-728) SSRF protection
- [031-447](https://www.opencre.org/cre/031-447) Whitelist all external (HTTP) input
- [146-706](https://www.opencre.org/cre/146-706) Enforce JSON schema before processing
- [148-420](https://www.opencre.org/cre/148-420) Log integrity
- [176-154](https://www.opencre.org/cre/176-154) Monitor expectation of usage intensity (e.g. number of requests)
- [184-284](https://www.opencre.org/cre/184-284) Log all security relevant events
- [220-442](https://www.opencre.org/cre/220-442) Model action privilege minimization
- [227-045](https://www.opencre.org/cre/227-045) Identify sensitive data and subject it to a policy
- [307-507](https://www.opencre.org/cre/307-507) Allow only trusted sources both build time and runtime; therefore perform integrity checks on all resources and code
- [316-272](https://www.opencre.org/cre/316-272) Whitelist CORS resources
- [368-633](https://www.opencre.org/cre/368-633) Enforce least privilege
- [426-842](https://www.opencre.org/cre/426-842) Verify the authenticity of both headers and payload
- [538-446](https://www.opencre.org/cre/538-446) Sanitize unstructured data
- [541-441](https://www.opencre.org/cre/541-441) Validate HTTP request headers
- [630-573](https://www.opencre.org/cre/630-573) Detect and protect against automation abuse
- [653-242](https://www.opencre.org/cre/653-242) Enforce schema on type/contents of structured data
- [657-084](https://www.opencre.org/cre/657-084) (SSRF) When depending on internal server input, use validation sanitization and whitelisting
- [660-052](https://www.opencre.org/cre/660-052) Validate max input/file sizes
- [675-168](https://www.opencre.org/cre/675-168) Sanitize filename metadata from untrusted origin if processing is required
- [715-223](https://www.opencre.org/cre/715-223) Ensure trusted origin of third party resources
- [814-322](https://www.opencre.org/cre/814-322) Whitelist data sources and sinks
- [820-421](https://www.opencre.org/cre/820-421) Authenticate HTTP headers added by a trusted proxy or SSO device
- [843-475](https://www.opencre.org/cre/843-475) Prompt injection I/O handling
- [340-375](https://www.opencre.org/cre/340-375) Use a dedicated secrets management solution
- [527-034](https://www.opencre.org/cre/527-034) Protect communication between application components
- [577-260](https://www.opencre.org/cre/577-260) Enforce integrity check for externally hosted assets (eg SRI)
- [636-854](https://www.opencre.org/cre/636-854) Encrypt all communications
- [774-888](https://www.opencre.org/cre/774-888) Do not store secrets in the code
- [857-718](https://www.opencre.org/cre/857-718) Protect against OS command injection attack

ASVS 4.0.3 requirements used:

- V4.1.3: Verify that the principle of least privilege exists - users should only be able to access functions, data files, URLs, controllers, services, and other resources, for which they possess specific authorization. This implies protection against spoofing and elevation of privilege.
- V4.1.5: Verify that access controls fail securely including when an exception occurs.
- V2.10.4: Verify passwords, integrations with databases and third-party systems, seeds and internal secrets, and API keys are managed securely and not included in the source code or stored within source code repositories. Such storage SHOULD resist offline attacks. The use of a secure software key store (L1), hardware TPM, or an HSM (L3) is recommended for password storage.
- V5.1.3: Verify that all input (HTML form fields, REST requests, URL parameters, HTTP headers, cookies, batch files, RSS feeds, etc) is validated using positive validation (allow lists).
- V5.1.4: Verify that structured data is strongly typed and validated against a defined schema including allowed characters, length and pattern (e.g. credit card numbers, e-mail addresses, telephone numbers, or validating that two related fields are reasonable, such as checking that suburb and zip/postcode match).
- V5.3.8: Verify that the application protects against OS command injection and that operating system calls use parameterized OS queries or use contextual command line output encoding.
- V6.4.1: Verify that a secrets management solution such as a key vault is used to securely create, store, control access to and destroy secrets.
- V9.2.2: Verify that encrypted communications such as TLS is used for all inbound and outbound connections, including for management ports, monitoring, authentication, API, or web service calls, database, cloud, serverless, mainframe, external, and partner connections. The server must not fall back to insecure or unencrypted protocols.
- V5.2.2: Verify that unstructured data is sanitized to enforce safety measures such as allowed characters and length.
- V5.2.6: Verify that the application protects against SSRF attacks, by validating or sanitizing untrusted data or HTTP file metadata, such as filenames and URL input fields, and uses allow lists of protocols, domains, paths and ports.
- V7.1.1: Verify that the application does not log credentials or payment details. Session tokens should only be stored in logs in an irreversible, hashed form.
- V7.1.2: Verify that the application does not log other sensitive data as defined under local privacy laws or relevant security policy.
- V7.1.3: Verify that the application logs security relevant events including successful and failed authentication events, access control failures, deserialization failures and input validation failures.
- V7.3.3: Verify that security logs are protected from unauthorized access and modification.
- V8.3.4: Verify that all sensitive data created and processed by the application has been identified, and ensure that a policy is in place on how to deal with sensitive data.
- V10.3.2: Verify that the application employs integrity protections, such as code signing or subresource integrity. The application must not load or execute code from untrusted sources, such as loading includes, modules, plugins, code, or libraries from untrusted sources or the Internet.
- V11.1.4: Verify that the application has anti-automation controls to protect against excessive calls such as mass data exfiltration, business logic requests, file uploads or denial of service attacks.
- V12.1.1: Verify that the application will not accept large files that could fill up storage or cause a denial of service.
- V12.3.1: Verify that user-submitted filename metadata is not used directly by system or framework filesystems and that a URL API is used to protect against path traversal.
- V12.6.1: Verify that the web or application server is configured with an allow list of resources or systems to which the server can send requests or load data/files from.
- V13.2.2: Verify that JSON schema validation is in place and verified before accepting input.
- V13.2.6: Verify that the message headers and payload are trustworthy and not modified in transit. Requiring strong encryption for transport (TLS only) may be sufficient in many cases as it provides both confidentiality and integrity protection. Per-message digital signatures can provide additional assurance on top of the transport protections for high-security applications but bring with them additional complexity and risks to weigh against the benefits.
- V14.2.4: Verify that third party components come from pre-defined, trusted and continually maintained repositories.
- V14.5.3: Verify that the Cross-Origin Resource Sharing (CORS) Access-Control-Allow-Origin header uses a strict allow list of trusted domains and subdomains to match against and does not support the "null" origin.
- V14.5.4: Verify that HTTP headers added by a trusted proxy or SSO devices, such as a bearer token, are authenticated by the application.

OpenCRE: https://www.opencre.org/
ASVS: https://github.com/OWASP/ASVS/tree/v4.0.3_release
CWE: https://cwe.mitre.org/
