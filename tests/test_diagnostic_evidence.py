"""Independent positive evidence and historical scope boundaries."""

import os
import stat
from types import SimpleNamespace

import pytest

import server


UNIT = "demo.service"
ABSENT = {"scope": None, "scope_absent": True, "observation_complete": True}


@pytest.fixture(autouse=True)
def host_view(monkeypatch):
    monkeypatch.setattr(server, "_host_root_uid_unmapped_in_userns", lambda: False)


def event(n=1, **fields):
    return {
        "unit": UNIT, "scope": "user", "uid": os.getuid(), "result": "exit-code",
        "event_id": f"{n:064x}", "boot_id": "a" * 32, "realtime_us": 200_000_000 + n,
        **fields,
    }


def source(monkeypatch, rows, schema=1):
    def read(path, *, owner_uid):
        assert path == server._INCIDENT_SOURCE and owner_uid == 0
        return {"schema_version": schema, "events": rows}, "unused"

    monkeypatch.setattr(server, "_read_json_file_no_symlink_with_sha256", read)


def test_collected_unit_has_history_but_no_live_journal_claim(monkeypatch):
    monkeypatch.setattr(server, "service_status", lambda unit: ABSENT)
    monkeypatch.setattr(server, "_run", lambda *a, **k: pytest.fail("unscoped read"))
    source(monkeypatch, [
        event(3), event(1), event(4, result="private", message="private"),
        event(2, memory_context={
            "status": "preceding_sample", "sample_sha256": "c" * 64, "observation_complete": True,
            "sample_realtime_us": 190_000_002, "age_us": 10_000_000, "raw": "private",
        }),
        event(5, unit="another.service"), event(6, uid=os.getuid() + 1),
    ])
    report = server.service_logs(UNIT)
    assert report["logs"] is None and not report["observation_complete"]
    hist = report["incident_history"]
    assert hist["state"] == "retained" and hist["more_retained"]
    assert not hist["negative_claim_supported"] and "private" not in str(hist)
    assert [r["event_id"] for r in hist["events"]] == [event(n)["event_id"] for n in (4, 3, 2)]
    assert hist["events"][0]["result"] == "other"
    assert hist["events"][2]["preceding_memory_age_us"] == 10_000_000


def test_manager_collision_and_user_filter(monkeypatch):
    source(monkeypatch, [event(), event(2, scope="system", uid=0)])
    assert server._incident_history(UNIT, ABSENT)["state"] == "unresolved_scope"
    system = {"scope": "system", "observation_complete": True}
    assert [r["scope"] for r in server._incident_history(UNIT, system)["events"]] == ["system"]
    for change in ({"scope_ambiguous": True}, {"observation_complete": False}):
        assert server._incident_history(UNIT, {**system, **change})["state"] == "unresolved_scope"
    source(monkeypatch, [event(uid=os.getuid() + 1)])
    empty = server._incident_history(UNIT, ABSENT)
    assert empty["state"] == "no_retained_match" and not empty["negative_claim_supported"]


@pytest.mark.parametrize("change", [
    {"sample_boot_id": "b" * 32}, {"boot_id": "b" * 32}, {"sample_sha256": "bad"},
    {"status": "missing"}, {"observation_complete": False}, {"age_us": 9},
    {"sample_realtime_us": 200_000_002, "age_us": -1},
    {"sample_realtime_us": 1, "age_us": 200_000_000},
])
def test_bad_memory_join_ignored(monkeypatch, change):
    source(monkeypatch, [event(memory_context={
        "status": "preceding_sample", "sample_sha256": "c" * 64, "observation_complete": True,
        "sample_realtime_us": 200_000_000, "age_us": 1, **change,
    })])
    assert server._incident_history(UNIT, ABSENT)["events"][0]["preceding_memory_age_us"] is None


@pytest.mark.parametrize("schema, rows", [
    (True, []), (2, []), (1, [None]), (1, [event(), event()]),
    (1, [event(event_id=None)]), (1, [event(boot_id="invalid")]), (1, [None] * 513),
])
def test_invalid_recorder_is_not_negative_evidence(monkeypatch, schema, rows):
    source(monkeypatch, rows, schema)
    hist = server._incident_history(UNIT, ABSENT)
    assert hist["state"] == "unusable_source" and not hist["events"]


def test_missing_symlink_wrong_owner_and_denied(monkeypatch, tmp_path):
    path = tmp_path / "source"
    monkeypatch.setattr(server, "_INCIDENT_SOURCE", path)
    assert server._incident_history(UNIT, ABSENT)["state"] == "source_missing"
    path.write_text("{}")
    with pytest.raises(RuntimeError):
        server._read_json_file_no_symlink_with_sha256(path, owner_uid=os.getuid() + 1)
    link = tmp_path / "link"
    link.symlink_to(path)
    with pytest.raises(RuntimeError):
        server._read_json_file_no_symlink_with_sha256(link)

    def denied(*a, **kw):
        raise PermissionError("private")

    monkeypatch.setattr(server, "_read_json_file_no_symlink_with_sha256", denied)
    hist = server._incident_history(UNIT, ABSENT)
    assert hist["state"] == "access_denied" and "private" not in str(hist)


@pytest.mark.parametrize("complete", [False, True])
def test_claims_are_independent(monkeypatch, complete):
    monkeypatch.setattr(server, "service_status", lambda unit: {
        "scope": "system", "observation_complete": True,
        "properties": {"ActiveState": "active", "MainPID": "42", "ControlGroup": "/demo.service"},
    })
    monkeypatch.setattr(server, "_process_snapshot", lambda *a, **kw: {
        "complete": complete, "processes": [],
        "process_resource_observation": {"processes": [{"pid": 42, "rss_kib": 512}]},
    })
    monkeypatch.setattr(server, "_runtime_identity_observation", lambda *a, **kw: {
        "identity_complete": False, "source_commit_or_repo_head": "a" * 40,
    })
    monkeypatch.setattr(server, "_run", lambda *a, **kw: {
        "returncode": 0, "rows_intact": True, "stdout_truncated": False,
        "stdout": "tcp cgroup:/demo.service" if complete else "",
    })
    report = server.service_runtime(UNIT)
    claims = report["evidence_by_claim"]
    assert claims["unit_state"] == "observed" and claims["resources"] == "positive_only"
    assert claims["revision"] == claims["release"] == "unknown"
    assert claims["process_tree"] == ("observed_same_uid" if complete else "unknown")
    assert claims["listeners"] == ("positive_only" if complete else "unknown")
    assert not report["listener_negative_claim_supported"]


@pytest.mark.parametrize("fault", [
    None, "directory_mode", "directory_owner", "link", "write", "mount", "file_mode",
])
def test_namespace_requires_protected_chain(monkeypatch, fault):
    assert server._incident_owner_view() == 0
    path = server._INCIDENT_SOURCE

    def metadata(p):
        if p == path:
            mode = stat.S_IFREG | (0o644 if fault == "file_mode" else 0o640)
        elif p == path.parent:
            mode = stat.S_IFDIR | 0o750
        else:
            mode = stat.S_IFDIR | 0o755
        owner = 65534
        if p == path.parents[1]:
            if fault == "directory_mode":
                mode |= 0o020
            if fault == "directory_owner":
                owner = 1000
            if fault == "link":
                mode = stat.S_IFLNK | 0o777
        return SimpleNamespace(st_uid=owner, st_mode=mode)

    def read(path, *, owner_uid):
        assert owner_uid == 65534 and fault is None
        return {"schema_version": 1, "events": [event()]}, "unused"

    with monkeypatch.context() as m:
        m.setattr(server, "_host_root_uid_unmapped_in_userns", lambda: True)
        m.setattr(server.Path, "lstat", metadata)
        m.setattr(os, "statvfs", lambda p: SimpleNamespace(
            f_flag=0 if fault == "mount" and p == path else os.ST_RDONLY,
        ))
        m.setattr(os, "access", lambda p, flags: fault == "write" and p == path.parent)
        m.setattr(server, "_read_json_file_no_symlink_with_sha256", read)
        hist = server._incident_history(UNIT, ABSENT)
    if fault:
        assert hist["state"] == "unusable_source" and not hist["events"]
    else:
        assert hist["ownership_view"] == "protected_unmapped_owner"
        assert hist["state"] == "retained"
