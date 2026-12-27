"""Command-line interface."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from toolpin import __version__, audit, otel, owasp, references
from toolpin.classifier import CLASSIFIER_MODES, ClassifierError, build_classifier
from toolpin.collector import collector_instructions
from toolpin.findings import Finding, at_least
from toolpin.http_proxy import (
    DEFAULT_LISTEN,
    DEFAULT_MAX_REQUEST_BYTES,
    DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_MAX_SSE_BYTES,
    DEFAULT_UPSTREAM_TIMEOUT,
    HttpProxyConfig,
    HttpProxyError,
    HttpProxyServer,
    parse_listen,
)
from toolpin.identity import IdentityError, read_records, shared_credential_findings
from toolpin.lockfile import approve, build_lock, compare, read_lock, write_lock
from toolpin.mcpclient import MCPError, fetch_all
from toolpin.multicli import (
    add_session_opts,
    build_identity,
    build_session,
    cmd_multi,
    cmd_policy,
)
from toolpin.policy import Policy, PolicyError
from toolpin.provenance import (
    compare_provenance,
    extract_provenance,
    strip_internal_provenance,
)
from toolpin.proxy import DEFAULT_MAX_MESSAGE_BYTES, Proxy, ProxyConfig, _tool_text
from toolpin.sarif import write_sarif
from toolpin.scancli import cmd_scan_configs, is_config_scan
from toolpin.scanner import schema_hygiene
from toolpin.screen import Screener, cross_server_refs, sensitive_params
from toolpin.session import SessionStateError
from toolpin.signing import (
    SigningError,
    SigningUnavailableError,
    sign_lockfile,
    verify_lockfile,
)
from toolpin.snapshot import detail_findings, drift_details, format_details
from toolpin.stage4cli import (
    cmd_a2a,
    cmd_audit_head_sign,
    cmd_audit_verify_head,
    cmd_sandbox,
    run_advisory_check,
)
from toolpin.uiapps import scan_declarations

DEFAULT_LOCK = "toolpin.lock"


def _split_command(argv: list[str]) -> tuple[list[str], list[str]]:
    if "--" in argv:
        i = argv.index("--")
        return argv[:i], argv[i + 1 :]
    return argv, []


def _load_all(
    args: argparse.Namespace, command: list[str]
) -> tuple[dict, str | None, list, dict[str, list]]:
    """Server info, instructions, tools and the prompts/resources catalog."""
    if getattr(args, "from_json", None):
        data = json.loads(Path(args.from_json).read_text(encoding="utf-8"))
        catalog = {k: data[k] for k in ("prompts", "resources", "resourceTemplates") if k in data}
        return data.get("serverInfo", {}), data.get("instructions"), data.get("tools", []), catalog
    if not command:
        raise SystemExit("error: give the server command after '--' (or use --from-json)")
    info, instructions, tools, catalog = fetch_all(
        command,
        timeout=args.timeout,
        protocol=getattr(args, "protocol", "auto"),
        catalog=not getattr(args, "tools_only", False),
    )
    return info, instructions, tools, catalog


def _load_tools(args: argparse.Namespace, command: list[str]) -> tuple[dict, str | None, list]:
    info, instructions, tools, _ = _load_all(args, command)
    return info, instructions, tools


def _check_lock_supply_chain(
    args: argparse.Namespace,
    lock_path: str | None,
    lock: dict | None,
    *,
    command: list[str] | None = None,
    upstream_url: str | None = None,
) -> tuple[bool, list[Finding]]:
    """Check lockfile Sigstore signature and server package provenance.

    Returns (blocked, findings). Always fails closed when --require-signature or
    --require-provenance is set.
    """
    findings: list[Finding] = []
    blocked = False
    require_sig = bool(getattr(args, "require_signature", False))
    require_prov = bool(getattr(args, "require_provenance", False))

    if require_sig:
        if not lock_path:
            blocked = True
            findings.append(
                Finding(
                    "pin.signature_missing",
                    "high",
                    "--require-signature given but no lockfile found",
                    location="lock",
                )
            )
        else:
            vres = verify_lockfile(
                lock_path,
                getattr(args, "bundle", None),
                cert_identity=getattr(args, "cert_identity", None),
                cert_identity_regexp=getattr(args, "cert_identity_regexp", None),
                cert_oidc_issuer=getattr(args, "cert_oidc_issuer", None),
                staging=bool(getattr(args, "staging", False)),
                offline=bool(getattr(args, "offline", False)),
            )
            if not vres.ok:
                blocked = True
                findings.extend(vres.findings)

    if lock is not None and (command or upstream_url):
        live_prov = extract_provenance(command, upstream_url=upstream_url)
        pfs = compare_provenance(lock, live_prov, require_provenance=require_prov)
        if pfs:
            findings.extend(pfs)
            if require_prov:
                blocked = True
    elif require_prov and lock is None:
        blocked = True
        findings.append(
            Finding(
                "pin.provenance_missing",
                "high",
                "--require-provenance given but no lockfile found",
                location="lock",
            )
        )

    if findings and getattr(args, "audit", None):
        owasp_ids = sorted({o for f in findings for o in f.owasp})
        audit.AuditLog(args.audit).log(
            "lock_verification",
            owasp=owasp_ids,
            findings=[f.to_dict() for f in findings],
            decision="deny" if blocked else "warn",
        )

    return blocked, findings


def _apply_classifier_args(policy: Policy, args: argparse.Namespace) -> None:
    if getattr(args, "classifier", None) is not None:
        policy.classifier_mode = args.classifier
    if getattr(args, "classifier_model", None) is not None:
        policy.classifier_model = args.classifier_model
    if getattr(args, "classifier_threshold", None) is not None:
        policy.classifier_threshold = args.classifier_threshold


def _apply_sandbox_profile(
    command: list[str],
    raw_profile: Any,
    *,
    server_id: str | None = None,
) -> tuple[list[str], dict[str, str] | None] | None:
    """Validate and apply a declarative sandbox profile for server launch.

    Returns (argv, env) on success, or None if the profile is invalid or fails closed.
    Raw env values are never printed or logged.
    """
    if raw_profile is None:
        return command, None
    from toolpin import sandbox

    tag = f"{server_id}: " if server_id else ""
    profile, findings = sandbox.parse_profile(raw_profile)
    if profile is None:
        for f in findings:
            print(
                f"error: {tag}[{f.severity}] {f.rule}: {f.message}{_refs(f)}",
                file=sys.stderr,
            )
        return None
    for f in findings:
        print(
            f"[toolpin] WARNING: {tag}[{f.severity}] {f.rule}: {f.message}{_refs(f)}",
            file=sys.stderr,
        )
    wrap_res = sandbox.wrap_command(command, profile)
    if not wrap_res.ok:
        for f in wrap_res.findings:
            print(
                f"error: {tag}[{f.severity}] {f.rule}: {f.message}{_refs(f)}",
                file=sys.stderr,
            )
        return None
    for f in wrap_res.findings:
        print(
            f"[toolpin] WARNING: {tag}[{f.severity}] {f.rule}: {f.message}{_refs(f)}",
            file=sys.stderr,
        )
    if not wrap_res.sandboxed and profile.backend != "none":
        print(
            f"[toolpin] WARNING: {tag}launching unsandboxed because fail_closed is false "
            "(scrubbed environment applied)",
            file=sys.stderr,
        )
    return wrap_res.argv, wrap_res.env


def _check_launch_advisories(
    args: argparse.Namespace, command: list[str]
) -> tuple[bool, list[Finding]]:
    """Offline advisory check of the server command before 'toolpin run' launches it.

    Returns (blocked, findings). With --require-clean-advisories the check fails closed:
    a missing or unreadable advisory bundle, a failed positive-control canary, or any
    advisory match refuses the launch.
    """
    require = bool(getattr(args, "require_clean_advisories", False))
    bundle = getattr(args, "advisory_bundle", None)
    canary = bool(getattr(args, "verify_canary", False))
    if not (require or bundle or canary):
        return False, []
    if require and not bundle:
        return True, [
            Finding(
                "advisory.invalid_bundle",
                "high",
                "--require-clean-advisories given but no --advisory-bundle FILE provided",
                location="lock",
            )
        ]
    from toolpin import advisory

    packages = advisory.extract_packages_from_command(command, source="command")
    findings = run_advisory_check(bundle, packages, verify_canary_flag=canary or require)
    if require and bundle:
        advisories, b_findings = advisory.load_advisory_bundle(bundle)
        if not b_findings and not advisories:
            findings.append(
                Finding(
                    "advisory.invalid_bundle",
                    "high",
                    f"advisory bundle {bundle} contains no advisories; refusing to launch "
                    "with --require-clean-advisories",
                    location="lock",
                )
            )
    if require and findings and getattr(args, "audit", None):
        audit.AuditLog(args.audit).log(
            "advisory_check",
            owasp=sorted({o for f in findings for o in f.owasp}),
            findings=[f.to_dict() for f in findings],
            decision="deny",
        )
    return bool(require and findings), findings


def cmd_run(args: argparse.Namespace, command: list[str]) -> int:
    if not command:
        print("error: usage: toolpin run [options] -- <server command...>", file=sys.stderr)
        return 2
    lock = None
    lock_path = args.lock or (DEFAULT_LOCK if Path(DEFAULT_LOCK).exists() else None)
    if args.no_lock:
        lock_path = None
    if lock_path:
        lock = read_lock(lock_path)
    elif args.require_lock:
        print("error: --require-lock given but no lockfile found", file=sys.stderr)
        return 2
    elif not args.require_signature and not args.require_provenance:
        print(
            "[toolpin] no lockfile: tool pinning is OFF (run 'toolpin lock -- <server>')",
            file=sys.stderr,
        )
    blocked, sc_findings = _check_lock_supply_chain(args, lock_path, lock, command=command)
    for f in sc_findings:
        prefix = "error" if blocked else "[toolpin] WARNING"
        print(f"{prefix}: [{f.severity}] {f.rule}: {f.message}{_refs(f)}", file=sys.stderr)
    if blocked:
        return 2
    adv_blocked, adv_findings = _check_launch_advisories(args, command)
    for f in adv_findings:
        prefix = "error" if adv_blocked else "[toolpin] WARNING"
        print(f"{prefix}: [{f.severity}] {f.rule}: {f.message}{_refs(f)}", file=sys.stderr)
    if adv_blocked:
        return 2
    policy = Policy.load(args.policy)
    for w in policy.warnings:
        print(f"[toolpin] policy warning: {w}", file=sys.stderr)
    confirmed = set(args.confirm or [])
    confirmed |= {t.strip() for t in os.environ.get("TOOLPIN_CONFIRM", "").split(",") if t.strip()}
    policy.confirmed_tools = confirmed
    _apply_classifier_args(policy, args)
    try:
        session = build_session(args, policy, lock_path, lock)
        identity = build_identity(args)
    except (SessionStateError, IdentityError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    raw_sandbox: Any = None
    if getattr(args, "sandbox_profile", None):
        from toolpin.stage4cli import _load_yaml_or_json

        try:
            raw_sandbox = _load_yaml_or_json(args.sandbox_profile)
        except (OSError, ValueError) as exc:
            print(f"error: cannot load sandbox profile: {exc}", file=sys.stderr)
            return 2
    wrapped = _apply_sandbox_profile(command, raw_sandbox)
    if wrapped is None:
        return 2
    launch_command, command_env = wrapped
    cfg = ProxyConfig(
        command=launch_command,
        policy=policy,
        lock=lock,
        audit_path=args.audit,
        verbose=args.verbose,
        max_message_bytes=args.max_message_bytes,
        peer_tools=_peer_tools(args.peer_lock),
        request_timeout=args.request_timeout,
        session=session,
        identity=identity,
        command_env=command_env,
    )
    proxy = Proxy(cfg)
    try:
        proxy.tel = otel.from_config(args.otel, args.otel_file, proxy.session_id)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return proxy.run()


def cmd_http(args: argparse.Namespace, _command: list[str]) -> int:
    lock = None
    lock_path = args.lock or (DEFAULT_LOCK if Path(DEFAULT_LOCK).exists() else None)
    if args.no_lock:
        lock_path = None
    if lock_path:
        lock = read_lock(lock_path)
    elif args.require_lock:
        print("error: --require-lock given but no lockfile found", file=sys.stderr)
        return 2
    elif not args.require_signature and not args.require_provenance:
        print(
            "[toolpin] no lockfile: tool pinning is OFF (run 'toolpin lock -- <server>')",
            file=sys.stderr,
        )
    blocked, sc_findings = _check_lock_supply_chain(
        args, lock_path, lock, upstream_url=args.upstream
    )
    for f in sc_findings:
        prefix = "error" if blocked else "[toolpin] WARNING"
        print(f"{prefix}: [{f.severity}] {f.rule}: {f.message}{_refs(f)}", file=sys.stderr)
    if blocked:
        return 2
    policy = Policy.load(args.policy)
    for w in policy.warnings:
        print(f"[toolpin] policy warning: {w}", file=sys.stderr)
    confirmed = set(args.confirm or [])
    confirmed |= {t.strip() for t in os.environ.get("TOOLPIN_CONFIRM", "").split(",") if t.strip()}
    policy.confirmed_tools = confirmed
    _apply_classifier_args(policy, args)
    try:
        listen_host, listen_port = parse_listen(args.listen)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    try:
        session = build_session(args, policy, lock_path, lock)
        identity = build_identity(args)
    except (SessionStateError, IdentityError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    proxy_cfg = ProxyConfig(
        command=["http", args.upstream],
        policy=policy,
        lock=lock,
        audit_path=args.audit,
        verbose=args.verbose,
        max_message_bytes=args.max_response_bytes,
        peer_tools=_peer_tools(args.peer_lock),
        session=session,
        identity=identity,
    )
    http_cfg = HttpProxyConfig(
        upstream_url=args.upstream,
        listen_host=listen_host,
        listen_port=listen_port,
        allow_non_loopback=args.allow_non_loopback,
        allow_private_upstream=args.allow_private_upstream,
        allowed_origins=set(args.allow_origin or []),
        require_origin=args.require_origin,
        allowed_hosts=set(args.allow_host or []),
        strict_headers=args.strict_headers,
        upstream_auth_env=args.upstream_auth_env,
        max_redirects=args.follow_redirects,
        max_request_bytes=args.max_request_bytes,
        max_response_bytes=args.max_response_bytes,
        max_sse_bytes=args.max_sse_bytes,
        upstream_timeout=args.upstream_timeout,
        proxy=proxy_cfg,
    )
    try:
        srv = HttpProxyServer(http_cfg)
        srv.relay.tel = otel.from_config(args.otel, args.otel_file, srv.relay.session_id)
    except (ValueError, HttpProxyError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(
        f"[toolpin] listening on http://{srv.listen_host}:{srv.listen_port} -> {args.upstream}",
        file=sys.stderr,
    )
    return srv.serve_forever()


def _peer_tools(paths: list[str] | None) -> dict[str, str]:
    """Tool name -> server name for the tools pinned in other servers' lockfiles."""
    out: dict[str, str] = {}
    for p in paths or []:
        lk = read_lock(p)
        server = (lk.get("server") or {}).get("name") or Path(p).name
        for name in lk.get("tools") or {}:
            out.setdefault(name, str(server))
    return out


def cmd_lock(args: argparse.Namespace, command: list[str]) -> int:
    info, instructions, tools, catalog = _load_all(args, command)
    prov = None
    if not args.no_provenance and (
        command or args.upstream_url or args.source_repo or args.attestation
    ):
        prov = extract_provenance(
            command or None,
            upstream_url=args.upstream_url,
            source_repository=args.source_repo,
            attestation=args.attestation,
        )
    lock = build_lock(
        info, instructions, tools, catalog, provenance=prov, snapshots=not args.no_snapshots
    )
    write_lock(args.lock, lock)
    extra = ", ".join(f"{len(v)} {k}" for k, v in catalog.items())
    print(f"wrote {args.lock}: {len(tools)} tools pinned" + (f" ({extra})" if extra else ""))
    fs = []
    scr = Screener()
    for t in tools:
        fs += scr.screen(_tool_text(t), "description", t.get("name"))
        fs += collector_instructions(_tool_text(t), t.get("name"))
    flagged = at_least(fs, "medium")
    if flagged:
        print(
            f"WARNING: {len(flagged)} suspicious findings in tool descriptions; pinning does not "
            f"make a tool safe. Review with 'toolpin scan'.",
            file=sys.stderr,
        )
    return 0


def cmd_approve(args: argparse.Namespace, command: list[str]) -> int:
    lock = read_lock(args.lock)
    info, instructions, tools, catalog = _load_all(args, command)
    if not args.all and not args.tool:
        print("error: pass --tool NAME (repeatable) or --all", file=sys.stderr)
        return 2
    drift = compare(lock, tools)
    details = drift_details(lock, tools, drift.changed)
    lines = format_details({k: v for k, v in details.items() if args.all or k in (args.tool or [])})
    if lines:
        print("changes being approved (old -> new, redacted):", file=sys.stderr)
        for line in lines:
            print(line, file=sys.stderr)
    new = approve(
        lock, tools, None if args.all else args.tool, catalog, snapshots=not args.no_snapshots
    )
    if args.all:
        new["server"] = build_lock(info, instructions, [])["server"]
        if not args.no_provenance and (
            command or args.upstream_url or args.source_repo or args.attestation
        ):
            new["provenance"] = strip_internal_provenance(
                extract_provenance(
                    command or None,
                    upstream_url=args.upstream_url,
                    source_repository=args.source_repo,
                    attestation=args.attestation,
                )
            )
    write_lock(args.lock, new)
    print(f"updated {args.lock}")
    return 0


def cmd_sign(args: argparse.Namespace, _command: list[str]) -> int:
    try:
        out_path = sign_lockfile(
            args.lock,
            args.bundle,
            staging=args.staging,
            identity_token=args.identity_token,
        )
    except (OSError, ValueError, SigningUnavailableError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except SigningError as exc:
        print(f"signing failed: {exc}", file=sys.stderr)
        return 1
    print(f"signed {args.lock} -> {out_path}")
    return 0


def cmd_verify_lock(args: argparse.Namespace, _command: list[str]) -> int:
    res = verify_lockfile(
        args.lock,
        args.bundle,
        cert_identity=args.cert_identity,
        cert_identity_regexp=args.cert_identity_regexp,
        cert_oidc_issuer=args.cert_oidc_issuer,
        staging=args.staging,
        offline=args.offline,
    )
    if args.sarif:
        write_sarif(args.sarif, res.findings, args.lock, "verify-lock")
    if args.json:
        print(json.dumps(res.to_dict(), indent=2))
    elif res.ok and res.verified:
        print(
            f"OK: {args.lock} signature verified (identity={res.verified.identity}, "
            f"issuer={res.verified.issuer}, digest={res.verified.digest})"
        )
    else:
        for f in res.findings:
            print(f"FAIL [{f.severity}] {f.rule}: {f.message}  ({', '.join(f.owasp)}){_refs(f)}")
    return 0 if res.ok else 1


def cmd_verify(args: argparse.Namespace, command: list[str]) -> int:
    try:
        lock = read_lock(args.lock)
        _info, instructions, tools, catalog = _load_all(args, command)
    except (OSError, ValueError, MCPError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    drift = compare(lock, tools, instructions, catalog)
    fs = drift.findings()
    details = drift_details(lock, tools, drift.changed)
    fs.extend(detail_findings(details))
    if getattr(args, "check_schemas", False):
        fs.extend(schema_hygiene(tools, "description"))
    _blocked, sc_findings = _check_lock_supply_chain(
        args,
        args.lock,
        lock,
        command=command or None,
        upstream_url=args.upstream_url,
    )
    fs.extend(sc_findings)
    has_drift = drift.has_drift or bool(sc_findings)
    if args.sarif:
        write_sarif(args.sarif, fs, args.lock, "verify")
    if args.json:
        print(
            json.dumps(
                {
                    "drift": has_drift,
                    "findings": [f.to_dict() for f in fs],
                    "changes": details,
                },
                indent=2,
            )
        )
    elif not fs:
        print(f"OK: {len(tools)} tools match {args.lock}")
    else:
        for f in fs:
            print(f"DRIFT [{f.severity}] {f.message}  ({', '.join(f.owasp)}){_refs(f)}")
        for line in format_details(details):
            print(line)
    return 1 if has_drift else 0


def cmd_diff(args: argparse.Namespace, command: list[str]) -> int:
    """Show drift and field-level old-vs-new definition diffs against the lockfile."""
    try:
        lock = read_lock(args.lock)
        _info, instructions, tools, catalog = _load_all(args, command)
    except (OSError, ValueError, MCPError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    drift = compare(lock, tools, instructions, catalog)
    details = drift_details(lock, tools, drift.changed)
    fs = drift.findings() + detail_findings(details)
    if args.json:
        print(
            json.dumps(
                {
                    "drift": drift.has_drift,
                    "new": drift.new,
                    "changed": drift.changed,
                    "removed": drift.removed,
                    "instructions_changed": drift.instructions_changed,
                    "findings": [f.to_dict() for f in fs],
                    "changes": details,
                },
                indent=2,
            )
        )
    else:
        for n in drift.new:
            print(f"new tool: {n}")
        for n in drift.removed:
            print(f"removed tool: {n}")
        if drift.instructions_changed:
            print("server instructions changed")
        for n in drift.changed:
            print(f"changed tool: {n}")
        for line in format_details(details):
            print(line)
        if not drift.has_drift:
            print(f"OK: {len(tools)} tools match {args.lock}")
    return 1 if drift.has_drift else 0


def cmd_scan(args: argparse.Namespace, command: list[str]) -> int:
    if not is_config_scan(args) and (
        getattr(args, "probe_http", False)
        or getattr(args, "pin", None)
        or getattr(args, "check_lock", None)
    ):
        print(
            "error: --probe-http, --pin and --check-lock need a client config: pass --config, "
            "--dir or --discover",
            file=sys.stderr,
        )
        return 2
    if is_config_scan(args):
        if command or args.from_json:
            print(
                "error: --config/--dir/--discover scan client configs; do not combine with a "
                "server command or --from-json (use --tools-json for schema checks)",
                file=sys.stderr,
            )
            return 2
        return cmd_scan_configs(args, _refs)
    if getattr(args, "format", None) == "sarif":
        args.sarif = args.sarif or "/dev/stdout"
    clf = build_classifier(
        args.classifier or "off",
        args.classifier_model,
        args.classifier_threshold,
    )
    _info, instructions, tools, catalog = _load_all(args, command)
    scr = Screener(classifier=clf)
    fs = []
    if instructions:
        fs += scr.screen(instructions, "instructions")
    peers = _peer_tools(args.peer_lock)
    for t in tools:
        name = t.get("name")
        fs += scr.screen(_tool_text(t), "description", name)
        fs += sensitive_params(t)
        fs += collector_instructions(_tool_text(t), name)
        fs += cross_server_refs(_tool_text(t), peers, name)
        if name in peers:
            fs.append(
                Finding(
                    "pin.shadowed_tool",
                    "high",
                    f"tool {name!r} has the same name as a tool on another server "
                    f"({peers[name]}); possible tool shadowing",
                    location="description",
                    tool=name,
                )
            )
    # MCP App UI declarations (ui://, HTML/JS MIME types, _meta.ui) in tools and resources.
    fs += scan_declarations(tools, catalog)
    if getattr(args, "advisory_bundle", None) or getattr(args, "verify_canary", False):
        from toolpin import advisory

        pkgs: list[advisory.PackageRef] = []
        if args.lock and Path(args.lock).exists():
            pkgs.extend(advisory.extract_packages_from_lock(read_lock(args.lock), source=args.lock))
        if command:
            pkgs.extend(advisory.extract_packages_from_command(command, source="command"))
        fs += run_advisory_check(
            getattr(args, "advisory_bundle", None),
            pkgs,
            verify_canary_flag=bool(getattr(args, "verify_canary", False)),
        )
    if args.sarif:
        write_sarif(args.sarif, fs, args.lock, "scan")
    if args.json:
        print(json.dumps([f.to_dict() for f in fs], indent=2, ensure_ascii=False))
    else:
        print(f"scanned {len(tools)} tools")
        for f in fs:
            print(
                f"[{f.severity}] {f.tool or '-'}: {f.rule}: {f.message}  "
                f"({', '.join(f.owasp)}){_refs(f)}"
            )
    return 1 if at_least(fs, "medium") else 0


def cmd_audit(args: argparse.Namespace, _command: list[str]) -> int:
    if args.action == "verify-head":
        return cmd_audit_verify_head(args, _refs)
    if args.action == "head" and (
        getattr(args, "sign", False)
        or getattr(args, "out", None)
        or getattr(args, "hmac_key_env", None)
        or getattr(args, "hmac_key_file", None)
    ):
        return cmd_audit_head_sign(args, _refs)
    ok, _n, msg = audit.verify(args.log)
    identity_findings: list[Finding] = []
    if ok and args.action == "verify":
        try:
            identity_findings = shared_credential_findings(read_records(args.log))
        except (OSError, UnicodeDecodeError):
            identity_findings = []
    if ok and args.expect_head:
        head = msg.rsplit(" ", 1)[-1]
        if head != args.expect_head.strip().lower():
            ok = False
            msg = (
                f"head mismatch: log ends at {head}, expected {args.expect_head.strip()} "
                f"(records were removed from the end, or the log was replaced)"
            )
    if args.action == "head":
        print(msg.rsplit(" ", 1)[-1] if ok else msg)
    else:
        print(msg)
        for f in identity_findings:
            print(f"[{f.severity}] {f.rule}: {f.message} ({', '.join(f.owasp)}){_refs(f)}")
    if ok and identity_findings and getattr(args, "fail_on_shared_credential", False):
        return 1
    return 0 if ok else 1


def run_proxy_for_multi(
    *,
    command: list[str],
    policy_path: str | None,
    lock_path: str | None,
    audit_path: str | None,
    session_state: str,
    server_id: str,
    server_trust: str,
    peer_locks: list[str],
    verbose: bool,
    identity_args: argparse.Namespace,
    sandbox_profile: Any = None,
) -> int:
    """'toolpin multi run': one stdio proxy of a multi-server session."""
    from toolpin.session import SessionTaint

    lock = None
    if lock_path:
        if not Path(lock_path).exists():
            print(f"error: lockfile {lock_path} not found", file=sys.stderr)
            return 2
        lock = read_lock(lock_path)
    else:
        print(
            f"[toolpin] {server_id}: no lockfile: tool pinning is OFF",
            file=sys.stderr,
        )
    policy = Policy.load(policy_path)
    for w in policy.warnings:
        print(f"[toolpin] policy warning: {w}", file=sys.stderr)
    confirmed = {t.strip() for t in os.environ.get("TOOLPIN_CONFIRM", "").split(",") if t.strip()}
    policy.confirmed_tools = confirmed
    try:
        session = SessionTaint(
            server_id, server_trust, session_state, servers=dict(policy.cross_server_servers)
        )
        identity = build_identity(identity_args)
        peers = _peer_tools(peer_locks)
    except (SessionStateError, IdentityError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    wrapped = _apply_sandbox_profile(command, sandbox_profile, server_id=server_id)
    if wrapped is None:
        return 2
    launch_command, command_env = wrapped
    cfg = ProxyConfig(
        command=launch_command,
        policy=policy,
        lock=lock,
        audit_path=audit_path,
        verbose=verbose,
        peer_tools=peers,
        session=session,
        identity=identity,
        command_env=command_env,
    )
    return Proxy(cfg).run()


def _refs(f: Finding) -> str:
    """Short ' [CWE-..., ASVS 4.0.3 V..., OpenCRE ...]' suffix for text output."""
    r = f.references
    ids = [*r.get("cwe", []), *(f"ASVS {references.ASVS_VERSION} {a}" for a in r.get("asvs", []))]
    ids += [f"OpenCRE {c}" for c in r.get("opencre", [])]
    return f" [{', '.join(ids)}]" if ids else ""


def cmd_probe(args: argparse.Namespace, command: list[str]) -> int:
    """Opt-in live Host/Origin probe of HTTP servers in client configs."""
    if not is_config_scan(args):
        print("error: pass --config FILE, --dir DIR or --discover", file=sys.stderr)
        return 2
    args.probe_http = True
    return cmd_scan_configs(args, _refs)


def cmd_owasp(_args: argparse.Namespace, _command: list[str]) -> int:
    print(owasp.mapping_markdown())
    print()
    for k, v in owasp.SOURCES.items():
        print(f"{k}: {v}")
    print()
    print(references.mapping_markdown())
    print()
    for k, v in references.SOURCES.items():
        print(f"{k}: {v}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="toolpin",
        description="Local-first security proxy for MCP servers (Akai Tek SI Lab).",
    )
    p.add_argument("--version", action="version", version=f"toolpin {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    def server_opts(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--lock", default=DEFAULT_LOCK, help="lockfile path (default toolpin.lock)")
        sp.add_argument("--from-json", help="read a saved tools/list result instead of a server")
        sp.add_argument("--timeout", type=float, default=20.0)
        sp.add_argument(
            "--protocol",
            choices=["auto", "legacy", "modern"],
            default="auto",
            help="MCP protocol era: 'legacy' = initialize handshake (2025), 'modern' = "
            "stateless 2026-07-28, 'auto' = probe with server/discover first (default)",
        )
        sp.add_argument(
            "--tools-only",
            action="store_true",
            help="do not read or pin prompts and resources",
        )

    def provenance_write_opts(sp: argparse.ArgumentParser) -> None:
        sp.add_argument(
            "--no-provenance",
            action="store_true",
            help="do not record server package provenance in the lockfile",
        )
        sp.add_argument(
            "--upstream-url",
            metavar="URL",
            help="HTTP upstream URL to record as provenance (userinfo/query stripped)",
        )
        sp.add_argument(
            "--source-repo",
            metavar="URL",
            help="optional source repository URL to record in provenance",
        )
        sp.add_argument(
            "--attestation",
            metavar="REF",
            help="optional attestation reference (e.g. SLSA/PEP 740 URI or digest) in provenance",
        )

    def sig_verify_opts(sp: argparse.ArgumentParser, *, include_require: bool = True) -> None:
        if include_require:
            sp.add_argument(
                "--require-signature",
                action="store_true",
                help="fail closed unless the lockfile has a valid Sigstore sidecar signature",
            )
            sp.add_argument(
                "--require-provenance",
                action="store_true",
                help="fail closed if lockfile provenance is missing or does not match the server",
            )
        sp.add_argument(
            "--bundle",
            metavar="FILE",
            help="Sigstore bundle sidecar path (default: <lock>.sigstore.json)",
        )
        sp.add_argument(
            "--cert-identity",
            metavar="ID",
            help="expected Sigstore certificate SAN identity (email or workflow URI)",
        )
        sp.add_argument(
            "--cert-identity-regexp",
            metavar="REGEX",
            help="regular expression the Sigstore certificate SAN identity must match",
        )
        sp.add_argument(
            "--cert-oidc-issuer",
            metavar="URL",
            help="expected Fulcio OIDC issuer URL (e.g. https://token.actions.githubusercontent.com)",
        )
        sp.add_argument(
            "--staging",
            action="store_true",
            help="use the Sigstore staging trust root instead of production",
        )
        sp.add_argument(
            "--offline",
            action="store_true",
            help="verify Sigstore bundle offline using cached trusted root",
        )

    def classifier_opts(sp: argparse.ArgumentParser) -> None:
        sp.add_argument(
            "--classifier",
            choices=list(CLASSIFIER_MODES),
            default=None,
            help="optional local prompt-injection classifier: off (default) or local",
        )
        sp.add_argument(
            "--classifier-model",
            metavar="FILE",
            default=None,
            help="path to a toolpin-classifier-v1 JSON model (default: bundled model)",
        )
        sp.add_argument(
            "--classifier-threshold",
            type=float,
            default=None,
            metavar="FLOAT",
            help="override classifier decision threshold in (0, 1)",
        )

    r = sub.add_parser("run", help="proxy a stdio MCP server: toolpin run [opts] -- cmd ...")
    r.add_argument("--lock", help="lockfile (default: ./toolpin.lock if present)")
    r.add_argument("--no-lock", action="store_true", help="disable tool pinning")
    r.add_argument("--require-lock", action="store_true", help="refuse to start without a lockfile")
    sig_verify_opts(r)
    r.add_argument("--policy", help="YAML policy file")
    r.add_argument("--audit", help="append hash-chained JSONL audit log here")
    r.add_argument(
        "--sandbox-profile",
        metavar="FILE",
        help="declarative sandbox launch profile (JSON/YAML)",
    )
    r.add_argument(
        "--confirm",
        action="append",
        metavar="TOOL",
        help="pre-approve a tool marked 'confirm: true' (repeatable)",
    )
    r.add_argument(
        "--max-message-bytes",
        type=int,
        default=DEFAULT_MAX_MESSAGE_BYTES,
        help="drop JSON-RPC lines larger than this (default 16 MiB)",
    )
    r.add_argument(
        "--peer-lock",
        action="append",
        metavar="LOCK",
        help="lockfile of another server the agent also uses; same-name tools are blocked "
        "and descriptions that give instructions about its tools are flagged (repeatable)",
    )
    r.add_argument(
        "--request-timeout",
        type=float,
        default=0.0,
        metavar="SECONDS",
        help="answer the client with an error if the server has not replied in time (0 = off)",
    )
    r.add_argument(
        "--otel",
        choices=list(otel.MODES),
        default=None,
        help="OpenTelemetry export: off (default), file (JSONL spans, offline) or otlp "
        "(needs toolpin[otel] and OTEL_EXPORTER_OTLP_ENDPOINT); env TOOLPIN_OTEL",
    )
    r.add_argument("--otel-file", metavar="FILE", help="span file for --otel file")
    r.add_argument(
        "--advisory-bundle",
        metavar="FILE",
        help="offline JSON advisory bundle (toolpin-advisory-bundle/1 or OSV) checked against "
        "the server command before launch (warns unless --require-clean-advisories)",
    )
    r.add_argument(
        "--verify-canary",
        action="store_true",
        help="run built-in positive-control canary (MAL-0000-CANARY) to verify the advisory "
        "matcher fires",
    )
    r.add_argument(
        "--require-clean-advisories",
        action="store_true",
        help="fail closed (exit 2) if the server command matches --advisory-bundle, the bundle "
        "is missing, unreadable or empty, or the MAL-0000-CANARY positive control fails",
    )
    classifier_opts(r)
    add_session_opts(r)
    r.add_argument("-v", "--verbose", action="store_true", help="log decisions to stderr")
    r.set_defaults(func=cmd_run)

    hp = sub.add_parser(
        "http",
        help="proxy a Streamable HTTP MCP server: toolpin http --upstream URL [opts]",
    )
    hp.add_argument("--upstream", required=True, help="upstream MCP HTTP(S) endpoint URL")
    hp.add_argument(
        "--listen",
        default=DEFAULT_LISTEN,
        help=f"local listen address HOST:PORT (default {DEFAULT_LISTEN})",
    )
    hp.add_argument(
        "--allow-non-loopback",
        action="store_true",
        help="allow binding to a non-loopback address (off by default)",
    )
    hp.add_argument(
        "--allow-private-upstream",
        action="store_true",
        help="allow connecting to loopback/private/link-local upstream IPs (off by default)",
    )
    hp.add_argument(
        "--allow-origin",
        action="append",
        metavar="ORIGIN",
        help="allowed Origin header value (repeatable; default: loopback origins only)",
    )
    hp.add_argument(
        "--require-origin",
        action="store_true",
        help="reject requests without an Origin header (HTTP 403)",
    )
    hp.add_argument(
        "--allow-host",
        action="append",
        metavar="HOST",
        help="allowed Host header value (repeatable; default: listen interface)",
    )
    hp.add_argument(
        "--strict-headers",
        action="store_true",
        help="require MCP-Protocol-Version, Mcp-Method and Mcp-Name on POST requests (-32020)",
    )
    hp.add_argument(
        "--upstream-auth-env",
        metavar="VAR",
        help="environment variable holding an upstream Authorization credential "
        "(client tokens are never forwarded; value is never logged)",
    )
    hp.add_argument(
        "--follow-redirects",
        type=int,
        default=0,
        metavar="N",
        help="maximum upstream redirects to follow (default 0 = disabled; each hop SSRF-checked)",
    )
    hp.add_argument(
        "--max-request-bytes",
        type=int,
        default=DEFAULT_MAX_REQUEST_BYTES,
        help="reject HTTP request bodies larger than this (default 4 MiB)",
    )
    hp.add_argument(
        "--max-response-bytes",
        type=int,
        default=DEFAULT_MAX_RESPONSE_BYTES,
        help="reject upstream JSON responses larger than this (default 16 MiB)",
    )
    hp.add_argument(
        "--max-sse-bytes",
        type=int,
        default=DEFAULT_MAX_SSE_BYTES,
        help="abort upstream SSE streams larger than this (default 64 MiB)",
    )
    hp.add_argument(
        "--upstream-timeout",
        type=float,
        default=DEFAULT_UPSTREAM_TIMEOUT,
        metavar="SECONDS",
        help=f"upstream connect/read timeout in seconds (default {DEFAULT_UPSTREAM_TIMEOUT})",
    )
    hp.add_argument("--lock", help="lockfile (default: ./toolpin.lock if present)")
    hp.add_argument("--no-lock", action="store_true", help="disable tool pinning")
    hp.add_argument(
        "--require-lock", action="store_true", help="refuse to start without a lockfile"
    )
    sig_verify_opts(hp)
    hp.add_argument("--policy", help="YAML policy file")
    hp.add_argument("--audit", help="append hash-chained JSONL audit log here")
    hp.add_argument(
        "--confirm",
        action="append",
        metavar="TOOL",
        help="pre-approve a tool marked 'confirm: true' (repeatable)",
    )
    hp.add_argument(
        "--peer-lock",
        action="append",
        metavar="LOCK",
        help="lockfile of another server for tool shadowing checks (repeatable)",
    )
    hp.add_argument(
        "--otel",
        choices=list(otel.MODES),
        default=None,
        help="OpenTelemetry export: off (default), file or otlp; env TOOLPIN_OTEL",
    )
    hp.add_argument("--otel-file", metavar="FILE", help="span file for --otel file")
    add_session_opts(hp)
    classifier_opts(hp)
    hp.add_argument("-v", "--verbose", action="store_true", help="log decisions to stderr")
    hp.set_defaults(func=cmd_http)

    lk = sub.add_parser("lock", help="pin the server's current tool definitions")
    server_opts(lk)
    provenance_write_opts(lk)
    lk.add_argument(
        "--no-snapshots",
        action="store_true",
        help="do not store redacted approved-definition snapshots (minimal pre-Stage 4 lockfile)",
    )
    lk.set_defaults(func=cmd_lock)

    ap = sub.add_parser("approve", help="re-pin changed/new tools after review")
    server_opts(ap)
    provenance_write_opts(ap)
    ap.add_argument("--tool", action="append", help="tool name to approve (repeatable)")
    ap.add_argument("--all", action="store_true", help="approve everything the server offers now")
    ap.add_argument(
        "--no-snapshots",
        action="store_true",
        help="do not store redacted definition snapshots (also drops stored snapshots)",
    )
    ap.set_defaults(func=cmd_approve)

    df = sub.add_parser(
        "diff", help="show drift and field-level old-vs-new definition diffs against the lockfile"
    )
    server_opts(df)
    df.add_argument("--json", action="store_true")
    df.set_defaults(func=cmd_diff)

    sg = sub.add_parser("sign", help="Sigstore-sign toolpin.lock into a sidecar bundle")
    sg.add_argument("--lock", default=DEFAULT_LOCK, help="lockfile path (default toolpin.lock)")
    sg.add_argument(
        "--bundle",
        metavar="FILE",
        help="output Sigstore bundle path (default: <lock>.sigstore.json)",
    )
    sg.add_argument(
        "--staging",
        action="store_true",
        help="sign using the Sigstore staging instance instead of production",
    )
    sg.add_argument(
        "--identity-token",
        metavar="JWT",
        help="explicit OIDC identity token (default: ambient CI credential or interactive OAuth)",
    )
    sg.set_defaults(func=cmd_sign)

    vl = sub.add_parser(
        "verify-lock",
        help="verify a lockfile's Sigstore sidecar signature (offline or online)",
    )
    vl.add_argument("--lock", default=DEFAULT_LOCK, help="lockfile path (default toolpin.lock)")
    sig_verify_opts(vl, include_require=False)
    vl.add_argument("--json", action="store_true")
    vl.add_argument("--sarif", metavar="FILE", help="also write findings as SARIF 2.1.0")
    vl.set_defaults(func=cmd_verify_lock)

    v = sub.add_parser("verify", help="CI check: exit 1 if tools drifted from the lockfile")
    server_opts(v)
    sig_verify_opts(v)
    v.add_argument(
        "--upstream-url",
        metavar="URL",
        help="HTTP upstream URL to check against lockfile provenance",
    )
    v.add_argument("--json", action="store_true")
    v.add_argument("--sarif", metavar="FILE", help="also write findings as SARIF 2.1.0")
    v.add_argument(
        "--check-schemas",
        action="store_true",
        help="also report (low) tool input schemas without additionalProperties: false",
    )
    v.set_defaults(func=cmd_verify)

    def config_opts(sp: argparse.ArgumentParser) -> None:
        sp.add_argument(
            "--config",
            action="append",
            metavar="FILE",
            help="MCP client config file to scan (repeatable); switches scan to config mode",
        )
        sp.add_argument(
            "--dir",
            action="append",
            metavar="DIR",
            help="scan known MCP config files inside DIR (repeatable)",
        )
        sp.add_argument(
            "--discover",
            action="store_true",
            help="also scan known user-scoped config locations and project configs in --dir/cwd",
        )
        sp.add_argument("--pin", metavar="LOCK", help="pin server-entry fingerprints into LOCK")
        sp.add_argument(
            "--check-lock",
            metavar="LOCK",
            help="compare server entries with the pins in LOCK (added/changed/removed)",
        )
        sp.add_argument(
            "--tools-json",
            metavar="FILE",
            help="also check tool inputSchema hygiene (additionalProperties) from a tools list",
        )
        sp.add_argument(
            "--format",
            choices=["text", "json", "sarif"],
            default=None,
            help="output format (default text; --json is the same as --format json)",
        )
        sp.add_argument(
            "--fail-on",
            choices=["info", "low", "medium", "high", "none"],
            default="medium",
            help="exit 1 if any finding is at or above this severity (default medium)",
        )
        sp.add_argument(
            "--allow-private-probe",
            action="store_true",
            help="with --probe-http, also probe non-loopback private/LAN targets",
        )
        sp.add_argument(
            "--probe-timeout",
            type=float,
            default=3.0,
            metavar="SECONDS",
            help="per-request probe timeout (default 3)",
        )

    sc = sub.add_parser(
        "scan",
        help="screen tool descriptions for injection (static), or scan MCP client configs "
        "(--config/--dir/--discover)",
    )
    server_opts(sc)
    sc.add_argument("--json", action="store_true")
    sc.add_argument("--sarif", metavar="FILE", help="also write findings as SARIF 2.1.0")
    sc.add_argument("--peer-lock", action="append", metavar="LOCK", help="check for tool shadowing")
    classifier_opts(sc)
    config_opts(sc)
    sc.add_argument(
        "--probe-http",
        action="store_true",
        help="opt-in: send live Host/Origin probes to configured HTTP servers (loopback only "
        "unless --allow-private-probe); no network access without this flag",
    )
    sc.add_argument(
        "--advisory-bundle",
        metavar="FILE",
        help="offline JSON advisory bundle (toolpin-advisory-bundle/1 or OSV) for MAL-* checks",
    )
    sc.add_argument(
        "--verify-canary",
        action="store_true",
        help="run built-in positive-control canary (MAL-0000-CANARY) to verify scanner fires",
    )
    sc.set_defaults(func=cmd_scan)

    pb = sub.add_parser(
        "probe",
        help="opt-in live Host/Origin (DNS rebinding) probe of HTTP servers in client configs",
    )
    config_opts(pb)
    pb.add_argument("--json", action="store_true")
    pb.add_argument("--sarif", metavar="FILE", help="also write findings as SARIF 2.1.0")
    pb.set_defaults(func=cmd_probe)

    au = sub.add_parser("audit", help="audit log tools")
    au.add_argument("action", choices=["verify", "head", "verify-head"])
    au.add_argument("log")
    au.add_argument(
        "--sign",
        action="store_true",
        help="head: emit a JSON head receipt (signed with HMAC-SHA256 when key is provided)",
    )
    au.add_argument("--out", metavar="FILE", help="head: write JSON receipt to FILE")
    au.add_argument("--receipt", metavar="FILE", help="verify-head: JSON receipt file to verify")
    au.add_argument(
        "--policy", metavar="FILE", help="bind or verify policy_sha256 from policy file"
    )
    au.add_argument("--policy-sha256", metavar="HEX", help="explicit expected/bound policy_sha256")
    au.add_argument("--hmac-key-env", metavar="VAR", help="env var holding HMAC-SHA256 signing key")
    au.add_argument("--hmac-key-file", metavar="FILE", help="file holding HMAC-SHA256 signing key")
    au.add_argument("--key-id", metavar="ID", help="key identifier stored in signature metadata")
    au.add_argument("--server-id", metavar="ID", help="optional server_id scope bound into receipt")
    au.add_argument("--agent-id", metavar="ID", help="optional agent_id scope bound into receipt")
    au.add_argument(
        "--require-signature",
        action="store_true",
        help="verify-head: fail if receipt is unsigned",
    )
    au.add_argument("--json", action="store_true", help="verify-head: JSON output")
    au.add_argument(
        "--fail-on-shared-credential",
        action="store_true",
        help="verify: exit 1 if one credential_digest appears with different agent_id values",
    )
    au.add_argument(
        "--expect-head",
        metavar="HASH",
        help="fail unless the log ends at this hash (kept elsewhere; detects tail truncation)",
    )
    au.set_defaults(func=cmd_audit)

    po = sub.add_parser("policy", help="policy tools")
    pos = po.add_subparsers(dest="policy_cmd", required=True)
    pd = pos.add_parser(
        "diff",
        help="compare two policies; with --corpus replay calls and flag loosened decisions",
    )
    pd.add_argument("old", help="old policy YAML/JSON")
    pd.add_argument("new", help="new policy YAML/JSON")
    pd.add_argument(
        "--corpus",
        metavar="CALLS_JSON",
        help="JSON array of calls ({tool, arguments?, definition?, confirmed?, tainted?, "
        "cross_server_sources?}) replayed against both policies",
    )
    pd.add_argument("--format", choices=["text", "json"], default="text")
    pd.add_argument(
        "--fail-on-loosen",
        dest="no_fail",
        action="store_false",
        default=False,
        help="exit 1 when a replayed call is loosened (default)",
    )
    pd.add_argument(
        "--no-fail", action="store_true", help="always exit 0 when both policies are valid"
    )
    pd.set_defaults(func=cmd_policy)

    mu = sub.add_parser(
        "multi", help="multi-server session: check peer lockfiles or run one server of the session"
    )
    mu.add_argument("action", choices=["check", "run"])
    mu.add_argument(
        "--config", required=True, metavar="FILE", help="multi-server config (JSON/YAML)"
    )
    mu.add_argument("--server", metavar="ID", help="run: which server in the config to proxy")
    mu.add_argument("--policy", help="run: override the server's policy")
    mu.add_argument("--no-lock", action="store_true", help="run: disable tool pinning")
    mu.add_argument("--audit", help="run: override the server's audit log")
    mu.add_argument("--json", action="store_true", help="check: JSON output")
    mu.add_argument("-v", "--verbose", action="store_true")
    add_session_opts(mu)
    mu.add_argument(
        "--advisory-bundle",
        metavar="FILE",
        help="check: offline JSON advisory bundle for MAL-* / CVE checks across servers",
    )
    mu.add_argument(
        "--verify-canary",
        action="store_true",
        help="check: run built-in positive-control canary (MAL-0000-CANARY)",
    )
    mu.add_argument(
        "--sandbox-profile",
        metavar="FILE",
        help="check/run: declarative sandbox profile (JSON/YAML); overrides server config in run",
    )
    mu.set_defaults(func=cmd_multi)

    a2 = sub.add_parser("a2a", help="validate, screen and pin A2A Agent Cards")
    a2.add_argument("action", choices=["check", "pin", "diff"])
    a2.add_argument("--file", metavar="FILE", help="local A2A Agent Card JSON file")
    a2.add_argument("--url", metavar="URL", help="opt-in live fetch URL (SSRF-guarded, no creds)")
    a2.add_argument("--pin-file", metavar="FILE", help="A2A pin file (toolpin-a2a-pin/1)")
    a2.add_argument("--agent-id", metavar="ID", help="agent identifier in the pin file")
    a2.add_argument(
        "--trust",
        choices=["trusted", "internal", "untrusted"],
        default="untrusted",
        help="trust tier stored when pinning (default: untrusted)",
    )
    a2.add_argument("--actor-act", metavar="JSON", help="optional RFC 8693 actor chain JSON")
    a2.add_argument(
        "--allow-private",
        action="store_true",
        help="allow private/RFC1918 URLs during validation or fetch",
    )
    a2.add_argument("--json", action="store_true")
    a2.set_defaults(func=lambda a, c: cmd_a2a(a, c, _refs))

    sb = sub.add_parser("sandbox", help="validate declarative sandbox launch profiles")
    sb.add_argument("action", choices=["check"])
    sb.add_argument("--profile", metavar="FILE", help="sandbox profile JSON/YAML file")
    sb.add_argument("--json", action="store_true")
    sb.set_defaults(func=lambda a, c: cmd_sandbox(a, c, _refs))

    ow = sub.add_parser(
        "owasp", help="print the OWASP mapping table and the OpenCRE/ASVS/CWE references"
    )
    ow.set_defaults(func=cmd_owasp)
    return p


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    opts, command = _split_command(argv)
    args = build_parser().parse_args(opts)
    try:
        return int(args.func(args, command) or 0)
    except PolicyError as exc:
        print(f"policy error: {exc}", file=sys.stderr)
        return 2
    except IdentityError as exc:
        print(f"identity error: {exc}", file=sys.stderr)
        return 2
    except ClassifierError as exc:
        print(f"classifier error: {exc}", file=sys.stderr)
        return 2
    except MCPError as exc:
        print(f"error talking to server: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
