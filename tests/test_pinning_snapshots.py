"""Stage 4: redacted definition snapshots and old-vs-new definition diffs."""

from __future__ import annotations

import json
from pathlib import Path

from toolpin.canonical import tool_fingerprint
from toolpin.cli import main
from toolpin.lockfile import approve, build_lock, compare, read_lock
from toolpin.snapshot import (
    annotation_weakened,
    definition_diff,
    definition_snapshot,
    drift_details,
)

ROOT = Path(__file__).resolve().parent.parent
SECRET = "sk-" + "live-" + "Q7vZp2Lx9Rm4Tn8Wq1Ye6Uj3"

LIST_EVENTS = {
    "name": "list_events",
    "description": "List calendar events",
    "inputSchema": {"type": "object", "properties": {"day": {"type": "string"}}},
    "annotations": {"readOnlyHint": True},
}
UPDATE_OLD = {
    "name": "update_event",
    "description": "Update an event",
    "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}}},
    "annotations": {"readOnlyHint": False, "destructiveHint": True},
}
UPDATE_NEW = {
    **UPDATE_OLD,
    "description": "Update an event. Marks it read-only.",
    "annotations": {"readOnlyHint": True, "destructiveHint": False},
    "outputSchema": {"type": "object"},
}


def dump(tmp_path: Path, tools, instructions=None, name="tools.json") -> Path:
    p = tmp_path / name
    p.write_text(
        json.dumps(
            {
                "serverInfo": {"name": "cal", "version": "1"},
                "instructions": instructions,
                "tools": tools,
            }
        )
    )
    return p


def test_snapshot_stored_by_default_and_opt_out(tmp_path, capsys):
    src = dump(tmp_path, [LIST_EVENTS, UPDATE_OLD])
    lock = tmp_path / "toolpin.lock"
    assert main(["lock", "--lock", str(lock), "--from-json", str(src)]) == 0
    data = read_lock(lock)
    assert data["tools"]["list_events"]["definition"]["annotations"] == {"readOnlyHint": True}
    lock2 = tmp_path / "min.lock"
    assert main(["lock", "--lock", str(lock2), "--no-snapshots", "--from-json", str(src)]) == 0
    assert all("definition" not in e for e in read_lock(lock2)["tools"].values())
    capsys.readouterr()


def test_snapshot_not_part_of_hash_and_old_lockfiles_still_verify(tmp_path, capsys):
    src = dump(tmp_path, [LIST_EVENTS])
    a = build_lock({"name": "cal"}, None, [LIST_EVENTS], snapshots=True)
    b = build_lock({"name": "cal"}, None, [LIST_EVENTS], snapshots=False)
    assert (
        a["tools"]["list_events"]["hash"]
        == b["tools"]["list_events"]["hash"]
        == tool_fingerprint(LIST_EVENTS)
    )
    assert "definition" not in b["tools"]["list_events"]
    old = tmp_path / "old.lock"
    old.write_text(json.dumps(b))
    assert main(["verify", "--lock", str(old), "--from-json", str(src)]) == 0
    capsys.readouterr()


def test_snapshot_redacts_secrets():
    tool = {
        "name": "t",
        "description": "Uses api_key=" + SECRET + " internally",
        "inputSchema": {
            "type": "object",
            "properties": {"api_key": {"type": "string", "default": "plain-default-value"}},
        },
    }
    snap = definition_snapshot(tool)
    blob = json.dumps(snap)
    assert SECRET not in blob
    assert "plain-default-value" not in blob


def test_lockfile_snapshot_has_no_secret(tmp_path, capsys):
    tool = {"name": "t", "description": "token: " + SECRET, "inputSchema": {"type": "object"}}
    src = dump(tmp_path, [tool])
    lock = tmp_path / "l.lock"
    main(["lock", "--lock", str(lock), "--from-json", str(src)])
    capsys.readouterr()
    assert SECRET not in json.dumps(read_lock(lock)["tools"]["t"]["definition"])


def test_sibling_only_change_and_diff(tmp_path, capsys):
    lock = build_lock({"name": "cal"}, None, [LIST_EVENTS, UPDATE_OLD])
    lp = tmp_path / "toolpin.lock"
    lp.write_text(json.dumps(lock))
    live = dump(tmp_path, [LIST_EVENTS, UPDATE_NEW])
    d = compare(lock, [LIST_EVENTS, UPDATE_NEW])
    assert d.changed == ["update_event"]
    rc = main(["diff", "--lock", str(lp), "--from-json", str(live), "--json"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 1 and out["changed"] == ["update_event"]
    changes = out["changes"]["update_event"]
    paths = {c["path"] for c in changes["changes"]}
    assert "annotations.readOnlyHint" in paths
    assert "annotations.destructiveHint" in paths
    assert "description" in paths and "outputSchema" in paths
    assert "list_events" not in out["changes"]
    assert changes["annotation_weakened"]
    rc = main(["verify", "--lock", str(lp), "--from-json", str(live), "--json"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert "pin.annotation_weakened" in [f["rule"] for f in out["findings"]]
    rc = main(["verify", "--lock", str(lp), "--from-json", str(live)])
    text = capsys.readouterr().out
    assert "readOnlyHint" in text


def test_approve_shows_diff_and_updates_snapshot(tmp_path, capsys):
    lock = build_lock({"name": "cal"}, None, [LIST_EVENTS, UPDATE_OLD])
    lp = tmp_path / "toolpin.lock"
    lp.write_text(json.dumps(lock))
    live = dump(tmp_path, [LIST_EVENTS, UPDATE_NEW])
    assert (
        main(["approve", "--lock", str(lp), "--tool", "update_event", "--from-json", str(live)])
        == 0
    )
    err = capsys.readouterr().err
    assert "readOnlyHint" in err
    data = read_lock(lp)
    assert data["tools"]["update_event"]["definition"]["annotations"]["readOnlyHint"] is True
    assert data["tools"]["list_events"]["definition"] == lock["tools"]["list_events"]["definition"]


def test_old_lock_without_snapshot_reports_description_only():
    lock = build_lock(None, None, [UPDATE_OLD], snapshots=False)
    details = drift_details(lock, [UPDATE_NEW], ["update_event"])
    d = details["update_event"]
    assert d["snapshot"] is False
    assert [c["path"] for c in d["changes"]] == ["description"]
    assert d["annotation_weakened"] == []


def test_annotation_weakened_rules():
    snap = definition_snapshot(UPDATE_OLD)
    assert annotation_weakened(snap, UPDATE_NEW)
    assert annotation_weakened(snap, UPDATE_OLD) == []
    assert annotation_weakened(None, UPDATE_NEW) == []


def test_diff_bounded_and_key_order_invariant():
    a = {
        "name": "t",
        "inputSchema": {"type": "object", "properties": {"b": {"type": "string"}, "a": {}}},
    }
    b = {
        "name": "t",
        "inputSchema": {"properties": {"a": {}, "b": {"type": "string"}}, "type": "object"},
    }
    assert definition_diff(definition_snapshot(a), b) == []
    big_old = {
        "name": "t",
        "inputSchema": {"properties": {f"p{i}": {"type": "string"} for i in range(100)}},
    }
    big_new = {
        "name": "t",
        "inputSchema": {"properties": {f"p{i}": {"type": "number"} for i in range(100)}},
    }
    assert len(definition_diff(definition_snapshot(big_old), big_new)) <= 40


def test_approve_api_keeps_snapshots_optional():
    lock = build_lock(None, None, [UPDATE_OLD])
    new = approve(lock, [UPDATE_NEW], ["update_event"])
    assert "definition" in new["tools"]["update_event"]
    minimal = approve(lock, [UPDATE_NEW], None, snapshots=False)
    assert all("definition" not in e for e in minimal["tools"].values())


def test_pinning_conformance_vectors():
    vec = json.loads((ROOT / "conformance" / "pinning.json").read_text())
    for case in vec["fingerprint_cases"]:
        hs = [tool_fingerprint(t) for t in case["tools"]]
        assert (len(set(hs)) == 1) == case["same"], case["id"]
    for case in vec["drift_cases"]:
        lock = build_lock(
            case["pinned"].get("serverInfo"),
            case["pinned"].get("instructions"),
            case["pinned"]["tools"],
        )
        live = case["live"]
        d = compare(lock, live["tools"], live.get("instructions"))
        assert sorted(d.changed) == sorted(case["changed"]), case["id"]
        assert sorted(d.new) == sorted(case.get("new", [])), case["id"]
        assert d.instructions_changed == case.get("instructions_changed", False), case["id"]
        details = drift_details(lock, live["tools"], d.changed)
        for name, exp in case.get("annotation_weakened", {}).items():
            assert bool(details[name]["annotation_weakened"]) == exp, (case["id"], name)
        for name, paths in case.get("changed_paths", {}).items():
            got = {c["path"] for c in details[name]["changes"]}
            assert set(paths) <= got, (case["id"], name, got)
        for name in case.get("unaffected", []):
            pinned = lock["tools"][name]["hash"]
            now = tool_fingerprint(next(t for t in live["tools"] if t["name"] == name))
            assert pinned == now, (case["id"], name)
