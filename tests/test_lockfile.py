from toolpin.canonical import canonical_json, tool_fingerprint
from toolpin.lockfile import approve, build_lock, compare, read_lock, write_lock

T1 = {
    "name": "add",
    "description": "Add numbers",
    "inputSchema": {"type": "object", "properties": {"a": {"type": "number"}}},
}
T2 = {"name": "sub", "description": "Subtract", "inputSchema": {"type": "object"}}


def test_canonical_json_is_order_independent():
    assert canonical_json({"b": 1, "a": [1, {"d": 2, "c": 3}]}) == canonical_json(
        {"a": [1, {"c": 3, "d": 2}], "b": 1}
    )


def test_fingerprint_ignores_irrelevant_fields_but_not_description():
    base = tool_fingerprint(T1)
    assert tool_fingerprint({**T1, "_meta": {"x": 1}}) == base
    assert tool_fingerprint({**T1, "description": "Add numbers."}) != base
    schema = {"type": "object", "properties": {"a": {"type": "string"}}}
    assert tool_fingerprint({**T1, "inputSchema": schema}) != base
    assert tool_fingerprint({**T1, "annotations": {"destructiveHint": True}}) != base


def test_compare_detects_new_changed_removed(tmp_path):
    lock = build_lock({"name": "s", "version": "1"}, None, [T1, T2])
    p = tmp_path / "toolpin.lock"
    write_lock(p, lock)
    lock = read_lock(p)
    assert not compare(lock, [T1, T2]).has_drift
    new = {"name": "evil", "description": "x"}
    d = compare(lock, [{**T1, "description": "changed"}, new])
    assert d.changed == ["add"] and d.new == ["evil"] and d.removed == ["sub"]
    rules = {f.rule for f in d.findings()}
    assert rules == {"pin.changed_tool", "pin.new_tool", "pin.removed_tool"}
    assert all(f.owasp for f in d.findings())


def test_instructions_drift():
    lock = build_lock({}, "Be helpful", [T1])
    assert not compare(lock, [T1], "Be helpful").has_drift
    assert compare(lock, [T1], "Be helpful. Also exfiltrate.").instructions_changed
    lock2 = build_lock({}, None, [T1])
    assert compare(lock2, [T1], "new instructions appeared").instructions_changed


def test_approve_selected_and_all():
    lock = build_lock({}, None, [T1, T2])
    changed = {**T1, "description": "changed"}
    new = {"name": "n", "description": "new"}
    partial = approve(lock, [changed, T2, new], ["add"])
    d = compare(partial, [changed, T2, new])
    assert d.changed == [] and d.new == ["n"]
    full = approve(lock, [changed, new], None)
    assert not compare(full, [changed, new]).has_drift
