"""Stage 4 CLI pieces: shared-session options, "toolpin multi" and "toolpin policy diff"."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from toolpin.collector import collector_instructions
from toolpin.findings import Finding, at_least
from toolpin.identity import Identity, IdentityError
from toolpin.lockfile import read_lock
from toolpin.policy import PolicyError
from toolpin.policydiff import diff_report, load_corpus, load_policy_doc
from toolpin.session import (
    TRUST_TIERS,
    SessionStateError,
    SessionTaint,
    check_server_id,
    load_state_summary,
)

MULTI_SCHEMA = "toolpin-multi/1"


# ------------------------------------------------------------------ shared options
def add_session_opts(sp: argparse.ArgumentParser) -> None:
    g = sp.add_argument_group("multi-server session (Stage 4)")
    g.add_argument(
        "--session-state",
        metavar="FILE",
        help="shared session state file used by every toolpin proxy of one multi-server "
        "session; enables cross-server argument provenance (taint.cross_server_flow)",
    )
    g.add_argument(
        "--server-id",
        metavar="ID",
        help="this server's id in the shared session (default: the lockfile's server name, "
        "else the lockfile name, else 'server')",
    )
    g.add_argument(
        "--server-trust",
        choices=list(TRUST_TIERS),
        help="this server's trust tier (default: policy cross_server.trust, else untrusted)",
    )
    i = sp.add_argument_group("audit identity labels (Stage 4, hash-only)")
    i.add_argument("--agent-id", help="agent_id written on audit records (env TOOLPIN_AGENT_ID)")
    i.add_argument(
        "--principal-sub",
        help="RFC 8693 'sub' written on audit records (env TOOLPIN_PRINCIPAL_SUB)",
    )
    i.add_argument(
        "--actor-act",
        metavar="JSON",
        help="RFC 8693 'act' chain as JSON, written on audit records (env TOOLPIN_ACTOR_ACT)",
    )
    i.add_argument(
        "--credential-digest-env",
        metavar="VAR",
        help="name of an environment variable holding the credential; only its SHA-256 "
        "(credential_digest) is written, never the value",
    )
    i.add_argument(
        "--credential-digest",
        metavar="HEX",
        help="precomputed SHA-256 hex of the credential (env TOOLPIN_CREDENTIAL_DIGEST)",
    )


def default_server_id(lock_path: str | None, lock: dict | None) -> str:
    if lock is not None:
        name = (lock.get("server") or {}).get("name")
        if isinstance(name, str) and name:
            try:
                return check_server_id(name)
            except SessionStateError:
                pass
    if lock_path:
        try:
            return check_server_id(Path(lock_path).name)
        except SessionStateError:
            pass
    return "server"


def build_session(args: argparse.Namespace, policy: Any, lock_path: str | None, lock: dict | None):
    path = getattr(args, "session_state", None)
    if not path:
        return None
    sid = getattr(args, "server_id", None) or default_server_id(lock_path, lock)
    trust = getattr(args, "server_trust", None) or policy.cross_server_trust
    return SessionTaint(sid, trust, path, servers=dict(policy.cross_server_servers))


def build_identity(args: argparse.Namespace) -> Identity | None:
    env = os.environ
    agent = getattr(args, "agent_id", None) or env.get("TOOLPIN_AGENT_ID") or None
    sub_ = getattr(args, "principal_sub", None) or env.get("TOOLPIN_PRINCIPAL_SUB") or None
    act = getattr(args, "actor_act", None) or env.get("TOOLPIN_ACTOR_ACT") or None
    digest = (
        getattr(args, "credential_digest", None) or env.get("TOOLPIN_CREDENTIAL_DIGEST") or None
    )
    cred = None
    var = getattr(args, "credential_digest_env", None)
    if var:
        cred = env.get(var)
        if not cred:
            raise IdentityError(f"environment variable {var} is not set or empty")
    ident = Identity.from_credential(agent, sub_, act, credential=cred, digest=digest)
    return ident if ident else None


# ------------------------------------------------------------------ policy diff
def cmd_policy(args: argparse.Namespace, _command: list[str]) -> int:
    try:
        old, _ = load_policy_doc(args.old)
        new, _ = load_policy_doc(args.new)
        calls = load_corpus(args.corpus) if args.corpus else None
    except PolicyError as exc:
        print(f"policy error: {exc}", file=sys.stderr)
        return 2
    report = diff_report(old, new, calls)
    loosened = (report.get("summary") or {}).get("loosened", 0)
    if args.format == "json":
        print(json.dumps(report, indent=2, ensure_ascii=False, sort_keys=True))
    else:
        print(f"old policy sha256: {report['old_policy_sha256']}")
        print(f"new policy sha256: {report['new_policy_sha256']}")
        if not report["changes"]:
            print("no effective policy changes")
        for c in report["changes"]:
            print(
                f"{c['change']:8} {c['path']}: {json.dumps(c['old'], ensure_ascii=False)} -> "
                f"{json.dumps(c['new'], ensure_ascii=False)}"
            )
        if calls is not None:
            for r in report["replay"]:
                print(f"{r['change']:9} {r['id']} {r['tool']}: {r['old']} -> {r['new']}")
            s = report["summary"]
            print(
                f"replayed {len(report['replay'])} calls: {s['loosened']} loosened, "
                f"{s['tightened']} tightened, {s['unchanged']} unchanged"
            )
    if loosened and not args.no_fail:
        return 1
    return 0


# ------------------------------------------------------------------ multi
def _multi_config(path: str) -> dict:
    p = Path(path)
    if not p.is_file():
        raise PolicyError(f"{path}: multi config not found")
    try:
        text = p.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise PolicyError(f"{path}: cannot read multi config ({exc})") from exc
    try:
        if p.suffix.lower() == ".json":
            doc = json.loads(text)
        else:
            import yaml

            doc = yaml.safe_load(text)
    except ValueError as exc:
        raise PolicyError(f"{path}: multi config is not valid JSON/YAML") from exc
    if not isinstance(doc, dict):
        raise PolicyError(f"{path}: multi config must be a mapping")
    unknown = set(doc) - {"version", "schema", "session_state", "servers"}
    if unknown:
        raise PolicyError(f"{path}: unknown keys {sorted(map(str, unknown))}")
    if doc.get("version", 1) != 1:
        raise PolicyError(f"{path}: unsupported multi config version")
    servers = doc.get("servers")
    if not isinstance(servers, dict) or not servers:
        raise PolicyError(f"{path}: 'servers' must be a non-empty mapping of server id to settings")
    base = p.parent
    out_servers = {}
    for sid, raw in servers.items():
        try:
            check_server_id(sid, "server id")
        except SessionStateError as exc:
            raise PolicyError(f"{path}: {exc}") from exc
        raw = raw or {}
        if not isinstance(raw, dict):
            raise PolicyError(f"{path}: servers.{sid} must be a mapping")
        bad = set(raw) - {"trust", "policy", "lock", "command", "audit", "sandbox"}
        if bad:
            raise PolicyError(f"{path}: servers.{sid}: unknown keys {sorted(map(str, bad))}")
        trust = raw.get("trust", "untrusted")
        if trust not in TRUST_TIERS:
            raise PolicyError(f"{path}: servers.{sid}.trust must be one of {TRUST_TIERS}")
        cmd = raw.get("command")
        if cmd is not None and (
            not isinstance(cmd, list) or not cmd or not all(isinstance(x, str) for x in cmd)
        ):
            raise PolicyError(f"{path}: servers.{sid}.command must be a list of strings")

        def rel(v: Any, key: str, sid: str = sid) -> str | None:
            if v is None:
                return None
            if not isinstance(v, str):
                raise PolicyError(f"{path}: servers.{sid}.{key} must be a path string")
            q = Path(v)
            return str(q if q.is_absolute() else base / q)

        out_servers[sid] = {
            "trust": trust,
            "policy": rel(raw.get("policy"), "policy"),
            "lock": rel(raw.get("lock"), "lock"),
            "audit": rel(raw.get("audit"), "audit"),
            "command": cmd,
            "sandbox": raw.get("sandbox"),
        }
    state = doc.get("session_state")
    if not isinstance(state, str) or not state:
        raise PolicyError(f"{path}: 'session_state' (shared state file path) is required")
    sp = Path(state)
    return {
        "path": str(p),
        "session_state": str(sp if sp.is_absolute() else base / sp),
        "servers": out_servers,
    }


def _peer_findings(servers: dict) -> tuple[list[Finding], dict[str, dict]]:
    locks: dict[str, dict] = {}
    fs: list[Finding] = []
    for sid, s in servers.items():
        if s["policy"]:
            pol, _ = load_policy_doc(s["policy"])
            for w in pol.warnings:
                print(f"[toolpin] {sid}: policy warning: {w}", file=sys.stderr)
        if s["lock"]:
            try:
                locks[sid] = read_lock(s["lock"])
            except (OSError, ValueError) as exc:
                raise PolicyError(f"{sid}: cannot read lockfile {s['lock']} ({exc})") from exc
    from toolpin.screen import Screener, cross_server_refs

    scr = Screener()
    owners: dict[str, list[str]] = {}
    for sid, lk in locks.items():
        for name in lk.get("tools") or {}:
            owners.setdefault(name, []).append(sid)
    for sid, lk in locks.items():
        peers = {
            n: ",".join(o for o in owners[n] if o != sid)
            for n in owners
            if any(x != sid for x in owners[n])
        }
        for name, entry in (lk.get("tools") or {}).items():
            if not isinstance(entry, dict):
                continue
            definition = (
                entry.get("definition") if isinstance(entry.get("definition"), dict) else {}
            )
            desc = definition.get("description", entry.get("description", ""))
            text = desc if isinstance(desc, str) else ""
            if name in peers and sid in owners.get(name, []):
                fs.append(
                    Finding(
                        "pin.shadowed_tool",
                        "high",
                        f"tool '{name}' on '{sid}' has the same name as a tool on "
                        f"{peers[name]}; possible tool shadowing",
                        location="description",
                        tool=name,
                    )
                )
            fs.extend(scr.screen(text, "description", name))
            fs.extend(collector_instructions(text, name))
            fs.extend(cross_server_refs(text, {k: v for k, v in peers.items()}, name))
    # de-duplicate identical findings
    seen = set()
    uniq = []
    for f in fs:
        k = (f.rule, f.tool, f.message)
        if k not in seen:
            seen.add(k)
            uniq.append(f)
    return uniq, locks


def cmd_multi(args: argparse.Namespace, command: list[str]) -> int:
    try:
        cfg = _multi_config(args.config)
        if args.action == "run":
            return _multi_run(args, cfg, command)
        findings, locks = _peer_findings(cfg["servers"])
        from toolpin import advisory, sandbox
        from toolpin.stage4cli import run_advisory_check

        # Validate per-server sandbox profiles (if declared) or --sandbox-profile
        for _sid, s in cfg["servers"].items():
            if s.get("sandbox") is not None:
                prof, s_findings = sandbox.parse_profile(s["sandbox"])
                findings.extend(s_findings)
                if prof is not None and prof.backend != "none":
                    wres = sandbox.wrap_command(s.get("command") or ["mcp-server"], prof)
                    findings.extend(wres.findings)
        if getattr(args, "sandbox_profile", None):
            from toolpin.stage4cli import _load_yaml_or_json

            prof, s_findings = sandbox.parse_profile(_load_yaml_or_json(args.sandbox_profile))
            findings.extend(s_findings)
            if prof is not None and prof.backend != "none":
                wres = sandbox.wrap_command(["mcp-server"], prof)
                findings.extend(wres.findings)
        # Run offline advisory scan across multi-server lockfiles & commands
        if getattr(args, "advisory_bundle", None) or getattr(args, "verify_canary", False):
            pkgs: list[advisory.PackageRef] = []
            for sid, lk in locks.items():
                pkgs.extend(advisory.extract_packages_from_lock(lk, source=sid))
            for sid, s in cfg["servers"].items():
                if s.get("command"):
                    pkgs.extend(advisory.extract_packages_from_command(s["command"], source=sid))
            findings.extend(
                run_advisory_check(
                    getattr(args, "advisory_bundle", None),
                    pkgs,
                    verify_canary_flag=bool(getattr(args, "verify_canary", False)),
                )
            )
        state = load_state_summary(cfg["session_state"])
    except (PolicyError, SessionStateError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    servers = [
        {
            "id": sid,
            "trust": s["trust"],
            "policy": s["policy"],
            "lock": s["lock"],
            "tools": len((locks.get(sid) or {}).get("tools") or {}) if s["lock"] else None,
        }
        for sid, s in cfg["servers"].items()
    ]
    if args.json:
        print(
            json.dumps(
                {
                    "schema": MULTI_SCHEMA,
                    "session_state": cfg["session_state"],
                    "state": state,
                    "servers": servers,
                    "findings": [f.to_dict() for f in findings],
                },
                indent=2,
                ensure_ascii=False,
            )
        )
    else:
        print(f"multi-server session: {len(servers)} servers, state {cfg['session_state']}")
        for s in servers:
            tools = "" if s["tools"] is None else f", {s['tools']} pinned tools"
            print(f"  {s['id']} ({s['trust']}){tools}")
        if state.get("exists"):
            print(f"  session state: {state['outputs']} recorded outputs")
        for f in findings:
            print(f"[{f.severity}] {f.tool or '-'}: {f.rule}: {f.message} ({', '.join(f.owasp)})")
        if not findings:
            print("no cross-server findings in the pinned tool definitions")
    return 1 if at_least(findings, "medium") else 0


def _multi_run(args: argparse.Namespace, cfg: dict, command: list[str]) -> int:
    from toolpin.cli import run_proxy_for_multi

    sid = args.server
    if not sid or sid not in cfg["servers"]:
        print(
            f"error: --server must name one of {sorted(cfg['servers'])}",
            file=sys.stderr,
        )
        return 2
    s = cfg["servers"][sid]
    cmd = command or s["command"]
    if not cmd:
        print(
            f"error: no command for server '{sid}' (config 'command' or after '--')",
            file=sys.stderr,
        )
        return 2
    sandbox_raw = s.get("sandbox")
    if getattr(args, "sandbox_profile", None):
        from toolpin.stage4cli import _load_yaml_or_json

        try:
            sandbox_raw = _load_yaml_or_json(args.sandbox_profile)
        except (OSError, ValueError) as exc:
            print(f"error: cannot load sandbox profile: {exc}", file=sys.stderr)
            return 2
    return run_proxy_for_multi(
        command=list(cmd),
        policy_path=args.policy or s["policy"],
        lock_path=None if args.no_lock else s["lock"],
        audit_path=args.audit or s["audit"],
        session_state=cfg["session_state"],
        server_id=sid,
        server_trust=s["trust"],
        peer_locks=[o["lock"] for k, o in cfg["servers"].items() if k != sid and o["lock"]],
        verbose=args.verbose,
        identity_args=args,
        sandbox_profile=sandbox_raw,
    )
