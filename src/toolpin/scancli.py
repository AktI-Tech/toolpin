"""CLI handlers for the Stage 4 client-config scanner, probes and definition diffs."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import replace
from pathlib import Path
from typing import Any

from toolpin import __version__, advisory
from toolpin.findings import SEVERITY_ORDER, Finding, at_least
from toolpin.lockfile import read_lock, write_lock
from toolpin.references import references
from toolpin.sarif import write_sarif
from toolpin.scanner import (
    ConfigFile,
    build_client_config_pins,
    compare_client_config_pins,
    configs_in_dir,
    discover,
    entries_summary,
    load_config,
    scan_configs,
    schema_hygiene,
)
from toolpin.stage4cli import run_advisory_check


def collect_configs(args: argparse.Namespace) -> tuple[list[ConfigFile], list[str]]:
    paths: list[tuple[str, bool]] = []
    missing: list[str] = []
    for c in getattr(args, "config", None) or []:
        if Path(c).expanduser().is_file():
            paths.append((str(Path(c).expanduser()), True))
        else:
            missing.append(c)
    for d in getattr(args, "dir", None) or []:
        if not Path(d).is_dir():
            missing.append(d)
            continue
        paths.extend((str(p), True) for p in configs_in_dir(d))
    if getattr(args, "discover", False):
        for d in getattr(args, "dir", None) or [None]:
            paths.extend((str(p), False) for p in discover(d))
    seen: set[str] = set()
    configs = []
    for p, explicit in paths:
        key = str(Path(p).resolve())
        if key in seen:
            continue
        seen.add(key)
        configs.append(load_config(p, explicit))
    return configs, missing


def _emit(
    args: argparse.Namespace,
    fs: list[Finding],
    payload: dict[str, Any],
    text_lines: list[str],
    artifact: str,
    command: str,
    refs: Any,
) -> None:
    fmt = getattr(args, "format", None) or ("json" if getattr(args, "json", False) else "text")
    if getattr(args, "sarif", None):
        write_sarif(args.sarif, fs, artifact, command)
    if fmt == "json":
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    elif fmt == "sarif":
        from toolpin.sarif import to_sarif

        print(json.dumps(to_sarif(fs, artifact, command), indent=2, ensure_ascii=False))
    else:
        for line in text_lines:
            print(line)
        for f in fs:
            where = f.location or "-"
            print(f"[{f.severity}] {where}: {f.rule}: {f.message}  ({', '.join(f.owasp)}){refs(f)}")


def config_advisory_packages(configs: list[ConfigFile]) -> list[advisory.PackageRef]:
    """Package references launched by stdio server entries in client configs.

    Remote ``url`` entries have no launcher package and are skipped.
    """
    refs: list[advisory.PackageRef] = []
    for c in configs:
        if c.error:
            continue
        for e in c.entries:
            if not e.command:
                continue
            source = f"{Path(e.config_path).name}:{e.name}"
            refs.extend(advisory.extract_packages_from_command([e.command, *e.args], source=source))
    return refs


def config_advisory_findings(configs: list[ConfigFile], args: argparse.Namespace) -> list[Finding]:
    """Offline advisory / MAL-* check for ``scan --config/--dir/--discover``.

    Findings are reported with ``location="config"`` (lockfile scans keep ``"lock"``).
    """
    found = run_advisory_check(
        getattr(args, "advisory_bundle", None),
        config_advisory_packages(configs),
        verify_canary_flag=bool(getattr(args, "verify_canary", False)),
    )
    out: list[Finding] = []
    for f in found:
        if f.location == "lock":
            f = replace(f, location="config", owasp=[], references={})
            f.references = references(f.rule, "config")
        out.append(f)
    return out


def cmd_scan_configs(args: argparse.Namespace, refs: Any) -> int:
    configs, missing = collect_configs(args)
    if missing:
        for m in missing:
            print(f"error: config path not found: {m}", file=sys.stderr)
        return 2
    if not configs:
        print(
            "error: no MCP client config found; pass --config FILE, --dir DIR or --discover",
            file=sys.stderr,
        )
        return 2
    tools = None
    if getattr(args, "tools_json", None):
        try:
            data = json.loads(Path(args.tools_json).read_text(encoding="utf-8"))
            tools = data.get("tools", data) if isinstance(data, dict) else data
            if not isinstance(tools, list):
                raise ValueError("tools must be a list")
        except (OSError, ValueError) as exc:
            print(f"error: cannot read --tools-json: {exc}", file=sys.stderr)
            return 2
    fs = scan_configs(configs, schema_tools=tools)
    pin_info: dict[str, Any] = {}
    if getattr(args, "pin", None):
        bad = [c.path for c in configs if c.error]
        if bad:
            print(f"error: not pinning: unreadable config(s): {', '.join(bad)}", file=sys.stderr)
            return 2
        lock_path = Path(args.pin)
        if lock_path.exists():
            try:
                lock = read_lock(lock_path)
            except (OSError, ValueError) as exc:
                print(f"error: cannot read lockfile {args.pin}: {exc}", file=sys.stderr)
                return 2
        else:
            lock = {
                "version": 1,
                "generator": f"toolpin {__version__}",
                "server": {"name": None, "version": None, "instructions_sha256": None},
                "tools": {},
            }
        pins = build_client_config_pins(configs)
        existing = (lock.get("client_config") or {}).get("files") or {}
        merged = dict(existing)
        merged.update(pins["files"])
        lock["client_config"] = {"files": dict(sorted(merged.items()))}
        write_lock(lock_path, lock)
        pin_info = {"pinned": str(lock_path), "files": sorted(pins["files"])}
    if getattr(args, "check_lock", None):
        try:
            lock = read_lock(args.check_lock)
        except (OSError, ValueError) as exc:
            print(f"error: cannot read lockfile {args.check_lock}: {exc}", file=sys.stderr)
            return 2
        fs.extend(compare_client_config_pins(lock, configs))
    probes: list[dict[str, Any]] = []
    if getattr(args, "probe_http", False):
        from toolpin.probe import run_probes

        entries = [
            (e.name, e.url, e.config_path)
            for c in configs
            if not c.error
            for e in c.entries
            if e.url
        ]
        reports, pfs = run_probes(
            entries,
            allow_private=bool(getattr(args, "allow_private_probe", False)),
            timeout=float(getattr(args, "probe_timeout", 3.0)),
        )
        fs.extend(pfs)
        probes = [
            {
                "target": r.target,
                "server": r.server,
                "skipped": r.skipped,
                "results": [
                    {"check": x.check, "status": x.status, "outcome": x.outcome, "detail": x.detail}
                    for x in r.results
                ],
            }
            for r in reports
        ]
    if getattr(args, "advisory_bundle", None) or getattr(args, "verify_canary", False):
        fs.extend(config_advisory_findings(configs, args))
    fail_on = getattr(args, "fail_on", "medium")
    invalid = any(c.error for c in configs)
    failing = at_least(fs, fail_on) if fail_on != "none" else []
    payload = {
        "schema": "toolpin-client-config-scan/1",
        "configs": [
            {
                "path": c.path,
                "scope": c.scope,
                "format": c.fmt,
                "servers": len(c.entries),
                "error": c.error,
            }
            for c in configs
        ],
        "servers": entries_summary(configs),
        "findings": [f.to_dict() for f in fs],
        "probes": probes,
        **pin_info,
    }
    lines = [
        f"scanned {len(configs)} config file(s), {sum(len(c.entries) for c in configs)} servers"
    ]
    if pin_info:
        lines.append(f"pinned server entries into {pin_info['pinned']}")
    for p in probes:
        if p["skipped"]:
            lines.append(f"probe {p['server']}: skipped ({p['skipped']})")
        for x in p["results"]:
            lines.append(
                f"probe {p['server']} {p['target']}: {x['check']}: {x['outcome']} ({x['detail']})"
            )
    artifact = configs[0].path if configs else "mcp-config"
    _emit(args, fs, payload, lines, artifact, "scan", refs)
    if invalid:
        return 2
    return 1 if failing else 0


def is_config_scan(args: argparse.Namespace) -> bool:
    return bool(
        getattr(args, "config", None)
        or getattr(args, "dir", None)
        or getattr(args, "discover", False)
    )


def schema_findings_for_tools(tools: list[dict]) -> list[Finding]:
    return schema_hygiene(tools)


def severity_ok(name: str) -> bool:
    return name in SEVERITY_ORDER or name == "none"
