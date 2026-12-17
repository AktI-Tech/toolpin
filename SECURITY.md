# Security policy

toolpin is a security tool, so bugs in it can weaken the systems it protects. Thank you for
reporting them responsibly.

## Reporting a vulnerability

Please **do not open a public issue** for vulnerabilities. Report them privately through
[GitHub private vulnerability reporting](https://github.com/AktI-Tech/toolpin/security/advisories/new),
or email **akaiteklabs@mail.grokbot.com**, with:

- the affected version or commit,
- the steps to reproduce (a minimal MCP message sequence is ideal),
- the impact (for example, a screening bypass, a policy bypass, log tampering, or a crash
  of the relay).

We aim to acknowledge reports within 3 working days and to agree on a disclosure date with
you. We will credit you unless you prefer otherwise.

## Scope

In scope:
- bypasses of pinning, policy or the audit chain;
- the proxy relaying or forging messages incorrectly;
- secrets leaking through toolpin's own output or logs;
- crashes or hangs triggered by a malicious server or client.

Known limits of rule-based screening (see README "Limitations") are not vulnerabilities, but
new bypass techniques are welcome as benchmark cases. Please send them as a pull request to
`examples/servers/malicious_server.py` and `benchmark/`.

## Supported versions

Only the latest release gets fixes while the project is in alpha.
