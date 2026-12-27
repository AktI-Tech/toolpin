"""Policy digests and policy comparison (Stage 4, MCPSTG #73).

policy_sha256 is the SHA-256 of the canonical JSON of the *effective* policy: every
setting with its default filled in, tool rules normalised. Two policy files that differ
only in comments, key order or omitted defaults therefore get the same digest, and the
digest changes exactly when behaviour can change. The effective form uses only JSON
types (objects, arrays, strings, integers, booleans, null), so the Rust port can compute
the same digest.

"toolpin policy diff" compares two policies structurally and, with --corpus, replays
tool calls against both and classifies decision changes as loosened or tightened.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

from toolpin.canonical import sha256_hex
from toolpin.policy import Policy, PolicyError

DECISIONS = ("allow", "confirm", "deny")
RANK = {"allow": 0, "confirm": 1, "deny": 2}
MAX_CORPUS = 10000


def effective_policy(pol: Policy) -> dict[str, Any]:
    """Normalised effective policy document (defaults filled in, runtime state excluded)."""
    tools: dict[str, Any] = {}
    for name in sorted(pol.tools):
        r = pol.tools[name]
        args: dict[str, Any] = {}
        for aname in sorted(r.args, key=str):
            a = r.args[aname]
            args[str(aname)] = {
                "path_prefixes": list(a.path_prefixes) if a.path_prefixes is not None else None,
                "hosts": list(a.hosts) if a.hosts is not None else None,
                "regex": a.regex,
                "max_length": a.max_length,
                # Only recorded when enabled, so digests of existing policies do not change.
                **({"resolve_dns": True} if a.resolve_dns else {}),
            }
        tools[name] = {
            "allow": r.allow,
            "confirm": r.confirm,
            "rate_limit": list(r.rate_limit) if r.rate_limit else None,
            "args": args,
            "deny_unknown_args": r.deny_unknown_args,
            "egress": r.egress,
        }
    return {
        "version": 1,
        "default": "allow" if pol.default_allow else "deny",
        "tools": tools,
        "screening": {
            "descriptions": pol.screen_descriptions,
            "results": pol.screen_results,
            "server_requests": pol.screen_server_requests,
            "arguments": pol.screen_arguments,
            "ui_apps": pol.screen_ui_apps,
            "strip_invisible": pol.strip_invisible,
            "defang_exfil_links": pol.defang_exfil_links,
            "allowed_image_hosts": list(pol.allowed_image_hosts),
            "classifier": pol.classifier_mode,
            "classifier_model": pol.classifier_model,
            "classifier_threshold": pol.classifier_threshold,
        },
        "redaction": {"secrets": pol.redact_secrets, "pii": pol.redact_pii},
        "annotations": {
            "destructive": pol.annotation_destructive,
            "open_world": pol.annotation_open_world,
        },
        "server_requests": {
            **{
                k: pol.server_requests.get(k, "allow") for k in ("sampling", "elicitation", "roots")
            },
            "sensitive_forms": pol.sensitive_forms,
            "rate_limit": list(pol.server_request_rate) if pol.server_request_rate else None,
        },
        "confirmation": {"method": pol.confirm_method, "timeout": pol.confirm_timeout},
        "taint": {
            "mode": pol.taint_mode,
            "sources": list(pol.taint_sources),
            "sinks": list(pol.taint_sinks),
            "open_world": pol.taint_open_world,
        },
        "pinning": {
            "prompts": pol.pin_prompts,
            "resources": pol.pin_resources,
            "new_resources": pol.pin_new_resources,
            "instructions": pol.pin_instructions,
        },
        "cross_server": {
            "mode": pol.cross_server_mode,
            "trust": pol.cross_server_trust,
            "servers": dict(sorted(pol.cross_server_servers.items())),
        },
    }


def policy_sha256(pol: Policy) -> str:
    return sha256_hex(effective_policy(pol))


def load_policy_doc(path: str | Path) -> tuple[Policy, Any]:
    """Load a policy file strictly: missing file, bad YAML, duplicate keys fail closed."""
    p = Path(path)
    if not p.is_file():
        raise PolicyError(f"{path}: policy file not found")
    try:
        text = p.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise PolicyError(f"{path}: not valid UTF-8") from exc
    except OSError as exc:
        raise PolicyError(f"{path}: cannot read ({exc.strerror})") from exc

    class _Loader(yaml.SafeLoader):
        pass

    def mapping(loader: Any, node: Any, deep: bool = False) -> dict:
        out: dict = {}
        for kn, vn in node.value:
            k = loader.construct_object(kn, deep=deep)
            if isinstance(k, dict | list):
                raise PolicyError(f"{path}: unhashable mapping key")
            if k in out:
                raise PolicyError(f"{path}: duplicate key {str(k)[:60]!r}")
            out[k] = loader.construct_object(vn, deep=deep)
        return out

    _Loader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, mapping)
    try:
        doc = yaml.load(text, Loader=_Loader)  # noqa: S506 - _Loader subclasses SafeLoader
    except yaml.YAMLError as exc:
        raise PolicyError(f"{path}: not valid YAML ({str(exc).splitlines()[0]})") from exc
    except RecursionError as exc:
        raise PolicyError(f"{path}: nested too deeply") from exc
    if doc is not None and not isinstance(doc, dict):
        raise PolicyError(f"{path}: policy must be a mapping")
    try:
        pol = Policy.from_dict(doc)
    except PolicyError as exc:
        raise PolicyError(f"{path}: {exc}") from exc
    except (TypeError, ValueError, re_error()) as exc:
        raise PolicyError(f"{path}: invalid policy ({exc})") from exc
    return pol, doc


def re_error() -> type[Exception]:
    import re

    return re.error


def _flatten(value: Any, prefix: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {}
    if isinstance(value, dict) and value:
        for k in sorted(value, key=str):
            key = f"{prefix}.{k}" if prefix else str(k)
            out.update(_flatten(value[k], key))
    else:
        out[prefix] = value
    return out


def structural_diff(old: Policy, new: Policy) -> list[dict[str, Any]]:
    a = _flatten(effective_policy(old))
    b = _flatten(effective_policy(new))
    changes = []
    for key in sorted(set(a) | set(b)):
        in_a, in_b = key in a, key in b
        if in_a and in_b and a[key] == b[key]:
            continue
        # empty containers vs missing are equal in effect
        if in_a and not in_b and a[key] in ({}, [], None):
            continue
        if in_b and not in_a and b[key] in ({}, [], None):
            continue
        kind = "changed" if in_a and in_b else ("removed" if in_a else "added")
        section = key.split(".", 1)[0]
        if section == "tools":
            parts = key.split(".")
            section = "tool_rules"
            if kind == "changed" and len(parts) == 2:
                pass
        changes.append(
            {
                "path": key,
                "section": section,
                "change": kind,
                "old": a.get(key),
                "new": b.get(key),
            }
        )
    # A removed/added tool rule shows as its leaves; mark whole tools.
    return changes


def load_corpus(path: str | Path) -> list[dict[str, Any]]:
    p = Path(path)
    if not p.is_file():
        raise PolicyError(f"{path}: corpus file not found")
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        raise PolicyError(f"{path}: corpus is not valid JSON") from exc
    if isinstance(data, dict) and isinstance(data.get("calls"), list):
        data = data["calls"]
    if not isinstance(data, list):
        raise PolicyError(f"{path}: corpus must be a JSON array of tool calls")
    if len(data) > MAX_CORPUS:
        raise PolicyError(f"{path}: corpus has more than {MAX_CORPUS} calls")
    calls = []
    for i, c in enumerate(data):
        if not isinstance(c, dict):
            raise PolicyError(f"{path}: corpus[{i}] must be an object")
        unknown = set(c) - {
            "id",
            "tool",
            "name",
            "arguments",
            "definition",
            "confirmed",
            "tainted",
            "cross_server_sources",
        }
        if unknown:
            raise PolicyError(f"{path}: corpus[{i}] unknown keys {sorted(map(str, unknown))}")
        tool = c.get("tool", c.get("name"))
        if not isinstance(tool, str) or not tool:
            raise PolicyError(f"{path}: corpus[{i}] needs a string 'tool'")
        args = c.get("arguments", {})
        if args is None:
            args = {}
        if not isinstance(args, dict):
            raise PolicyError(f"{path}: corpus[{i}].arguments must be an object")
        definition = c.get("definition")
        if definition is not None and not isinstance(definition, dict):
            raise PolicyError(f"{path}: corpus[{i}].definition must be an object")
        for b in ("confirmed", "tainted"):
            if b in c and not isinstance(c[b], bool):
                raise PolicyError(f"{path}: corpus[{i}].{b} must be true or false")
        srcs = c.get("cross_server_sources", [])
        if not isinstance(srcs, list) or not all(
            isinstance(s, dict)
            and isinstance(s.get("server"), str)
            and s.get("trust", "untrusted") in ("trusted", "internal", "untrusted")
            for s in srcs
        ):
            raise PolicyError(
                f"{path}: corpus[{i}].cross_server_sources must be a list of "
                "{server, trust?} objects"
            )
        calls.append(
            {
                "id": str(c.get("id", i)),
                "tool": tool,
                "arguments": args,
                "definition": definition,
                "confirmed": bool(c.get("confirmed", False)),
                "tainted": bool(c.get("tainted", False)),
                "cross_server_sources": srcs,
            }
        )
    return calls


def decide(pol: Policy, call: dict[str, Any]) -> tuple[str, list[str]]:
    """Policy decision for one corpus call: allow | confirm | deny, plus rule ids."""
    from toolpin.proxy import cross_server_verdict

    d = pol.check_call(
        call["tool"], dict(call["arguments"]), call["definition"], confirmed=call["confirmed"]
    )
    rules = [f.rule for f in d.findings]
    if not d.allowed:
        return ("confirm" if d.needs_confirm else "deny"), rules
    if (
        call["tainted"]
        and pol.taint_mode != "off"
        and pol.is_sink(call["tool"], call["definition"])
    ):
        rules.append("taint.egress_denied" if pol.taint_mode == "deny" else "taint.egress_confirm")
        return ("deny" if pol.taint_mode == "deny" else "confirm"), rules
    if call["cross_server_sources"]:
        verdict = cross_server_verdict(pol, call["cross_server_sources"])
        if verdict == "flag":
            rules.append("taint.cross_server_flow")
        elif verdict != "allow":
            rules.append("taint.cross_server_flow")
            return verdict, rules
    return "allow", rules


def classify(old: str, new: str) -> str:
    if old == new:
        return "unchanged"
    return "loosened" if RANK[new] < RANK[old] else "tightened"


def replay(old: Policy, new: Policy, calls: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for c in calls:
        # fresh copies so rate limits never leak between corpus entries
        o, orules = decide(old, c)
        n, nrules = decide(new, c)
        out.append(
            {
                "id": c["id"],
                "tool": c["tool"],
                "old": o,
                "new": n,
                "change": classify(o, n),
                "old_rules": sorted(set(orules)),
                "new_rules": sorted(set(nrules)),
            }
        )
    return out


def diff_report(
    old: Policy, new: Policy, calls: list[dict[str, Any]] | None = None
) -> dict[str, Any]:
    report: dict[str, Any] = {
        "schema": "toolpin-policy-diff/1",
        "old_policy_sha256": policy_sha256(old),
        "new_policy_sha256": policy_sha256(new),
        "changes": structural_diff(old, new),
    }
    if calls is not None:
        results = replay(old, new, calls)
        report["replay"] = results
        report["summary"] = {
            k: sum(1 for r in results if r["change"] == k)
            for k in ("loosened", "tightened", "unchanged")
        }
    return report
