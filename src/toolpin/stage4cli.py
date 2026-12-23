"""Stage 4 Piece 3 CLI commands: a2a, sandbox, signed audit heads, and offline advisory checks."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from toolpin import a2a, advisory, audit, sandbox
from toolpin.findings import Finding, at_least
from toolpin.identity import IdentityError, parse_actor_act
from toolpin.policy import Policy, PolicyError


def _load_yaml_or_json(path: str | Path) -> Any:
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    if p.suffix.lower() == ".json":
        return json.loads(text)
    import yaml

    return yaml.safe_load(text)


def _read_hmac_key(args: argparse.Namespace) -> bytes | None:
    env_var = getattr(args, "hmac_key_env", None)
    key_file = getattr(args, "hmac_key_file", None)
    if env_var and key_file:
        raise ValueError("pass either --hmac-key-env or --hmac-key-file, not both")
    if env_var:
        val = os.environ.get(env_var)
        if not val:
            raise ValueError(f"environment variable {env_var!r} is unset or empty")
        return val.encode("utf-8")
    if key_file:
        raw = Path(key_file).read_bytes().strip()
        if not raw:
            raise ValueError(f"HMAC key file {key_file!r} is empty")
        return raw
    return None


def cmd_a2a(args: argparse.Namespace, _command: list[str], fmt_refs: Any) -> int:
    if bool(args.file) == bool(args.url):
        print("error: pass exactly one of --file FILE or --url URL", file=sys.stderr)
        return 2
    try:
        card = (
            a2a.load_card_file(args.file)
            if args.file
            else a2a.fetch_agent_card(args.url, allow_private=bool(args.allow_private))
        )
    except a2a.A2AError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    findings = a2a.validate_agent_card(card, allow_private=bool(args.allow_private))
    digest = a2a.card_digest(card)

    if args.action == "check":
        if args.pin_file and Path(args.pin_file).exists():
            try:
                pin_doc = a2a.load_pin_file(args.pin_file)
                pfs, _diff = a2a.diff_card_pin(card, pin_doc, agent_id=args.agent_id)
                findings.extend(pfs)
            except a2a.A2AError as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 2
        if args.json:
            print(
                json.dumps(
                    {
                        "name": card.get("name"),
                        "sha256": digest,
                        "findings": [f.to_dict() for f in findings],
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
        else:
            print(f"A2A card {card.get('name', '?')}: sha256={digest}")
            for f in findings:
                print(f"[{f.severity}] {f.rule}: {f.message} ({', '.join(f.owasp)}){fmt_refs(f)}")
            if not findings:
                print("OK: no findings")
        return 1 if at_least(findings, "medium") else 0

    if args.action == "pin":
        pin_path = args.pin_file or "a2a-pins.json"
        try:
            actor_act = parse_actor_act(args.actor_act) if args.actor_act else None
            pin_doc = a2a.load_pin_file(pin_path)
            aid, updated = a2a.pin_card(
                pin_doc,
                card,
                agent_id=args.agent_id,
                trust=args.trust,
                actor_act=actor_act,
            )
            a2a.save_pin_file(pin_path, updated)
        except (a2a.A2AError, IdentityError, ValueError, OSError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if args.json:
            print(
                json.dumps(
                    {
                        "agent_id": aid,
                        "pin_file": pin_path,
                        "sha256": digest,
                        "findings": [f.to_dict() for f in findings],
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
        else:
            print(f"pinned A2A card '{aid}' ({digest[:16]}...) to {pin_path}")
            for f in findings:
                print(f"[{f.severity}] {f.rule}: {f.message} ({', '.join(f.owasp)}){fmt_refs(f)}")
        return 1 if at_least(findings, "high") else 0

    # diff
    if not args.pin_file:
        print("error: 'toolpin a2a diff' requires --pin-file FILE", file=sys.stderr)
        return 2
    try:
        pin_doc = a2a.load_pin_file(args.pin_file)
        pfs, diff_info = a2a.diff_card_pin(card, pin_doc, agent_id=args.agent_id)
    except (a2a.A2AError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    all_findings = [*findings, *pfs]
    if args.json:
        print(
            json.dumps(
                {**diff_info, "findings": [f.to_dict() for f in all_findings]},
                indent=2,
                ensure_ascii=False,
            )
        )
    else:
        print(f"A2A diff {diff_info['agent_id']}: {diff_info['status']}")
        for f in all_findings:
            print(f"[{f.severity}] {f.rule}: {f.message} ({', '.join(f.owasp)}){fmt_refs(f)}")
    return 1 if at_least(all_findings, "medium") else 0


def cmd_sandbox(args: argparse.Namespace, command: list[str], fmt_refs: Any) -> int:
    try:
        raw = _load_yaml_or_json(args.profile) if args.profile else {}
    except (OSError, ValueError) as exc:
        print(f"error: cannot load sandbox profile: {exc}", file=sys.stderr)
        return 2
    profile, findings = sandbox.parse_profile(raw)
    wrap_res = None
    if profile is not None:
        cmd = command or ["mcp-server"]
        wrap_res = sandbox.wrap_command(cmd, profile)
        findings.extend(wrap_res.findings)

    if args.json:
        out: dict[str, Any] = {
            "valid": profile is not None,
            "findings": [f.to_dict() for f in findings],
        }
        if wrap_res is not None:
            out["wrap"] = wrap_res.to_dict()
        print(json.dumps(out, indent=2, ensure_ascii=False))
    else:
        if wrap_res is not None:
            status = (
                f"sandboxed ({wrap_res.backend_used})" if wrap_res.sandboxed else "NOT sandboxed"
            )
            print(f"sandbox check: {status}; env keys kept: {', '.join(wrap_res.env_keys)}")
        for f in findings:
            print(f"[{f.severity}] {f.rule}: {f.message} ({', '.join(f.owasp)}){fmt_refs(f)}")
        if not findings:
            print("OK: sandbox profile valid")
    if profile is None or (wrap_res is not None and not wrap_res.ok):
        return 1
    return 1 if at_least(findings, "high") else 0


def cmd_audit_head_sign(args: argparse.Namespace, fmt_refs: Any) -> int:
    try:
        hmac_key = _read_hmac_key(args)
        policy_sha = args.policy_sha256
        if not policy_sha and args.policy:
            policy_sha = Policy.load(args.policy).digest
        receipt = audit.build_head_receipt(
            args.log,
            policy_sha256=policy_sha,
            server_id=getattr(args, "server_id", None),
            agent_id=getattr(args, "agent_id", None),
            hmac_key=hmac_key,
            key_id=getattr(args, "key_id", None),
        )
    except (audit.AuditHeadError, PolicyError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    text = json.dumps(receipt, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(text, encoding="utf-8")
    else:
        print(text, end="")
    return 0


def cmd_audit_verify_head(args: argparse.Namespace, fmt_refs: Any) -> int:
    if not args.receipt:
        print("error: 'toolpin audit verify-head' requires --receipt FILE", file=sys.stderr)
        return 2
    try:
        hmac_key = _read_hmac_key(args)
        receipt = json.loads(Path(args.receipt).read_text(encoding="utf-8"))
        expected_policy = args.policy_sha256
        if not expected_policy and args.policy:
            expected_policy = Policy.load(args.policy).digest
    except (OSError, ValueError, PolicyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    ok, findings = audit.verify_head_receipt(
        args.log,
        receipt,
        expected_policy_sha256=expected_policy,
        hmac_key=hmac_key,
        require_signature=bool(args.require_signature),
    )
    if args.json:
        print(
            json.dumps(
                {"ok": ok, "findings": [f.to_dict() for f in findings]},
                indent=2,
                ensure_ascii=False,
            )
        )
    else:
        if ok:
            print(
                f"OK: audit head verified ({receipt.get('records')} records, "
                f"head {str(receipt.get('head_hash'))[:12]}...)"
            )
        else:
            for f in findings:
                print(f"[{f.severity}] {f.rule}: {f.message} ({', '.join(f.owasp)}){fmt_refs(f)}")
    return 0 if ok else 1


def run_advisory_check(
    bundle_path: str | None,
    packages: list[advisory.PackageRef],
    *,
    verify_canary_flag: bool = False,
) -> list[Finding]:
    findings: list[Finding] = []
    advisories: list[dict[str, Any]] = []
    if bundle_path:
        advisories, b_findings = advisory.load_advisory_bundle(bundle_path)
        findings.extend(b_findings)
    if verify_canary_flag:
        c_ok, c_findings = advisory.verify_canary(advisories)
        if not c_ok:
            findings.extend(c_findings)
    if advisories and packages:
        findings.extend(advisory.match_packages(packages, advisories))
    return findings
