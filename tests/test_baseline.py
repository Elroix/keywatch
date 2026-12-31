"""Saving, loading and diffing baselines."""

import json
from dataclasses import replace

import pytest

from keywatch.baseline import diff_snapshots, load_baseline, save_baseline
from keywatch.models import (
    ConnectionRecord,
    FormatError,
    KeywatchError,
    ProcessRecord,
    Snapshot,
)


def test_round_trip(snapshot, tmp_path):
    original = snapshot("windows_clean")
    path = tmp_path / "baseline.json"
    save_baseline(original, path)
    assert load_baseline(path).to_dict() == original.to_dict()
    assert [item.name for item in tmp_path.iterdir()] == ["baseline.json"]


def test_existing_baseline_needs_force(snapshot, tmp_path):
    path = tmp_path / "baseline.json"
    path.write_text("precious")
    with pytest.raises(KeywatchError, match="--force"):
        save_baseline(snapshot("windows_clean"), path)
    assert path.read_text() == "precious"
    save_baseline(snapshot("windows_clean"), path, force=True)
    assert load_baseline(path).host.hostname == "WS-01"


def _set(data, *keys, value):
    for key in keys[:-1]:
        data = data[key]
    data[keys[-1]] = value


@pytest.mark.parametrize(
    ("keys", "value", "message"),
    [
        (["schema_version"], 99, "unsupported schema_version"),
        (["host", "platform"], "beos", "platform must be"),
        (["signals", "input", "status"], "fine", "status must be"),
        (["signals", "input", "records"], {}, "records must be a list"),
        (["signals", "input", "issues"], [1], "issues must be"),
        (["signals", "processes", "records", 0, "pid"], "812", "wrong type"),
        (["signals", "processes", "records", 0, "pid"], True, "wrong type"),
        (["signals", "processes", "records", 0], {"pid": 1}, "missing field 'name'"),
        (["signals"], {}, "signals must contain"),
        (["extra"], 1, "unknown field"),
        (["created_at"], 5, "must be strings"),
    ],
)
def test_invalid_baselines_are_rejected(snapshot, tmp_path, keys, value, message):
    data = snapshot("windows_clean").to_dict()
    _set(data, *keys, value=value)
    path = tmp_path / "bad.json"
    path.write_text(json.dumps(data))
    with pytest.raises(FormatError, match=message):
        load_baseline(path)


@pytest.mark.parametrize("content", ["", "{", "[]", '"text"', "[" * 100_000])
def test_garbage_is_a_clean_error(tmp_path, content):
    path = tmp_path / "bad.json"
    path.write_text(content)
    with pytest.raises(KeywatchError):
        load_baseline(path)


def test_missing_baseline(tmp_path):
    with pytest.raises(KeywatchError, match="cannot read"):
        load_baseline(tmp_path / "none.json")


def test_new_pids_alone_are_not_a_change(snapshot):
    before, after = snapshot("windows_clean"), snapshot("windows_clean")
    signals = after.signals
    signals["processes"].records = [
        replace(p, pid=p.pid + 1, exe=p.exe.upper()) for p in after.records("processes")
    ]
    for name in ("input", "network"):
        signals[name].records = [replace(r, pid=r.pid + 1) for r in after.records(name)]
    diff = diff_snapshots(before, after)
    assert not any(
        (diff.new_processes, diff.path_changes, diff.new_input, diff.new_connections)
    )
    assert not (diff.new_persistence or diff.changed_persistence or diff.uncomparable)
    assert diff.notes == []


def test_windows_changes_are_all_found(snapshot):
    diff = diff_snapshots(snapshot("windows_clean"), snapshot("windows_suspicious"))
    assert diff.compared == ["processes", "input", "persistence", "network"]
    assert {p.name for p in diff.new_processes} == {"support.exe", "notes.exe"}
    [moved] = diff.path_changes
    assert moved.new_path.endswith(r"Temp\svchost.exe")
    assert moved.old_paths == [r"C:\Windows\System32\svchost.exe"]
    assert {(c.name, c.kind) for c in diff.new_input} == {
        ("svchost.exe", "low_level_keyboard_hook"),
        ("support.exe", "raw_input"),
    }
    assert {e.name for e in diff.new_persistence} == {
        "Windows Update Service",
        "Contoso Support",
    }
    [changed] = diff.changed_persistence
    assert "Program Files" in changed.old_command and "ProgramData" in changed.command
    assert {(c.name, c.remote_ip, c.first_external) for c in diff.new_connections} == {
        ("chrome.exe", "198.51.100.21", False),
        ("svchost.exe", "203.0.113.45", True),
        ("support.exe", "198.51.100.80", True),
    }


def test_linux_changes_are_all_found(snapshot):
    diff = diff_snapshots(snapshot("linux_clean"), snapshot("linux_suspicious"))
    assert [p.exe for p in diff.new_processes] == ["/dev/shm/.cache/kworker"]
    assert [c.name for c in diff.new_input] == ["kworker"]
    assert [e.location for e in diff.new_persistence] == ["/etc/cron.d/sysstat2"]
    assert [c.remote_ip for c in diff.new_connections] == ["203.0.113.99"]


def test_denied_signals_are_skipped_with_a_reason(snapshot):
    clean, denied = snapshot("windows_clean"), snapshot("windows_denied")
    diff = diff_snapshots(denied, clean)  # A blind baseline must not make all look new.
    assert diff.compared == ["processes"]
    assert not (diff.new_input or diff.new_persistence or diff.new_connections)
    assert "network not compared: the baseline has no data (denied)" in diff.notes
    assert any("different privileges" in note for note in diff.notes)
    assert "network not compared: the scan has no data (denied)" in (
        diff_snapshots(clean, denied).notes
    )


def test_hidden_path_is_neither_new_nor_moved(snapshot):
    clean, denied = snapshot("windows_clean"), snapshot("windows_denied")
    for before, after in ((clean, denied), (denied, clean)):
        diff = diff_snapshots(before, after)
        assert not diff.new_processes and not diff.path_changes
        assert [p.name for p in diff.uncomparable] == ["svchost.exe"]


def test_internal_and_repeated_sockets(snapshot):
    before, after = snapshot("windows_clean"), snapshot("windows_clean")
    after.signals["network"].records += [
        ConnectionRecord("10.0.0.9", 445, "ESTABLISHED", 4400),
        ConnectionRecord("203.0.113.9", 443, "ESTABLISHED", 4400),
        ConnectionRecord("203.0.113.9", 443, "CLOSE_WAIT", 4460),
        ConnectionRecord("203.0.113.8", 443, "TIME_WAIT", None),
    ]
    diff = diff_snapshots(before, after)
    assert [(c.name, c.remote_ip) for c in diff.new_connections] == [
        ("chrome.exe", "203.0.113.9"),
        ("(unknown program)", "203.0.113.8"),
    ]


def test_other_platform_is_refused_and_other_host_is_noted(snapshot):
    with pytest.raises(KeywatchError, match="cannot be compared"):
        diff_snapshots(snapshot("windows_clean"), snapshot("linux_clean"))
    other: Snapshot = snapshot("windows_clean")
    other.host = replace(other.host, hostname="WS-02")
    assert "WS-02" in diff_snapshots(other, snapshot("windows_clean")).notes[0]


def test_linux_names_are_case_sensitive(snapshot):
    after = snapshot("linux_clean")
    after.signals["processes"].records.append(ProcessRecord(9, "SSHD", "/usr/sbin/SSHD"))
    diff = diff_snapshots(snapshot("linux_clean"), after)
    assert [p.name for p in diff.new_processes] == ["SSHD"]
