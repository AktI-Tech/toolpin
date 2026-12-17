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
| `audit` | MCP08 (Lack of Audit and Telemetry) |
| `proxy` | MCP08 (Lack of Audit and Telemetry) |

MCP: https://owasp.org/www-project-mcp-top-10/
ASI: https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/
LLM: https://genai.owasp.org/llm-top-10/
