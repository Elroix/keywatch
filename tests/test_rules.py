"""Scoring, confidence and the allowlist."""

import json
import re
from datetime import date
from pathlib import Path

import pytest

from conftest import FIXTURES
from keywatch.baseline import diff_snapshots
from keywatch.models import (
    ConnectionRecord,
    FormatError,
    HostInfo,
    InputIndicator,
    PersistenceRecord,
    ProcessRecord,
    SignalResult,
    Snapshot,
)
from keywatch.rules import RULES, Allowlist, evaluate, load_allowlist

APP = r"C:\Program Files\App\app.exe"
TEMP_APP = r"C:\Users\pat\AppData\Local\Temp\app.exe"


def make(exe=APP, *, hook=False, online=False, startup=None, name="app.exe", platform="windows"):
    """Build a snapshot of one program with the chosen evidence."""
    records = {
        "processes": [ProcessRecord(5, name, exe)],
        "input": [InputIndicator("low_level_keyboard_hook", "WH_KEYBOARD_LL", 5)] if hook else [],
        "persistence": [PersistenceRecord("registry_run", "App", startup, "Run")] if startup else [],
        "network": [ConnectionRecord("203.0.113.5", 443, "ESTABLISHED", 5)] if online else [],
    }
    signals = {key: SignalResult(key, records=value) for key, value in records.items()}
    return Snapshot(HostInfo(platform, "h"), "2026-01-01T00:00:00+00:00", "fixture", signals)


def score_of(snapshot, **kwargs):
    [finding] = evaluate(snapshot, **kwargs)
    return finding


def rules_of(finding):
    return {hit.rule for hit in finding.hits}


def find(findings, name, part=""):
    [match] = [f for f in findings if f.name == name and part in (f.exe or "")]
    return match


def allow(tmp_path, **changes):
    """Load an allowlist with one entry."""
    entry = {
        "id": "app",
        "program": "App",
        "path": APP,
        "allow": ["input"],
        "justification": "Needed for accessibility.",
        **changes,
    }
    path = tmp_path / "allow.json"
    path.write_text(json.dumps({"version": 1, "entries": [entry]}))
    return load_allowlist(path, today=date(2026, 6, 1))


def test_ordinary_program_has_no_finding():
    assert evaluate(make()) == []


def test_volatile_path_with_external_socket():
    finding = score_of(make(TEMP_APP, online=True))
    assert rules_of(finding) == {
        "volatile-path",
        "external-connection",
        "volatile-path+external-connection",
    }
    assert (finding.score, finding.risk) == (45, "medium")


def test_input_access_with_persistence():
    finding = score_of(make(hook=True, startup=f'"{APP}" -q'))
    assert rules_of(finding) == {"input-access", "persistence", "input-access+persistence"}
    assert (finding.score, finding.risk) == (55, "medium")


def test_score_is_the_sum_of_its_reasons():
    for finding in evaluate(make(TEMP_APP, hook=True)):
        assert finding.score == sum(hit.weight for hit in finding.hits)
        assert all(hit.reason for hit in finding.hits)


def test_suspicious_windows_scan(snapshot):
    before, after = snapshot("windows_clean"), snapshot("windows_suspicious")
    findings = evaluate(
        after, diff_snapshots(before, after), load_allowlist(FIXTURES / "allowlist.json")
    )
    bad = findings[0]
    assert bad.exe.endswith(r"Temp\svchost.exe")
    assert (bad.score, bad.risk, bad.confidence) == (100, "high", "high")
    assert {"path-change", "system-name-imitation", "new-persistence"} <= rules_of(bad)
    assert any("different, trusted device" in step for step in bad.next_steps)
    assert not any(f.risk in ("medium", "high") for f in findings[1:])
    support = find(findings, "support.exe")
    assert support.score == 0 and not support.hits
    assert {hit.allowlist_id for hit in support.suppressed} == {"contoso-support"}
    assert all(hit.justification for hit in support.suppressed)


def test_the_same_scan_without_the_allowlist_flags_the_support_client(snapshot):
    before, after = snapshot("windows_clean"), snapshot("windows_suspicious")
    findings = evaluate(after, diff_snapshots(before, after))
    assert find(findings, "support.exe").risk == "high"


def test_suspicious_linux_scan(snapshot):
    before, after = snapshot("linux_clean"), snapshot("linux_suspicious")
    findings = evaluate(after, diff_snapshots(before, after))
    assert (findings[0].exe, findings[0].risk) == ("/dev/shm/.cache/kworker", "high")
    assert find(findings, "gnome-shell").score == 0


def test_unchanged_programs_get_a_visible_deduction(snapshot):
    clean = snapshot("windows_clean")
    diff = diff_snapshots(clean, snapshot("windows_clean"))
    nvda = find(evaluate(clean, diff), "nvda.exe")
    assert (nvda.hits[-1].rule, nvda.hits[-1].weight) == ("unchanged-since-baseline", -30)
    assert nvda.score == 25  # Reduced, not hidden: the baseline itself may be bad.


def test_no_deduction_for_what_the_baseline_could_not_check(snapshot):
    clean = snapshot("windows_clean")
    diff = diff_snapshots(snapshot("windows_denied"), clean)
    assert "unchanged-since-baseline" not in rules_of(find(evaluate(clean, diff), "nvda.exe"))


def test_startup_entry_without_a_running_program(snapshot):
    before, after = snapshot("windows_clean"), snapshot("windows_suspicious")
    updater = find(evaluate(after, diff_snapshots(before, after)), "updater.exe")
    assert updater.pids == []
    assert "changed-persistence" in rules_of(updater)


def test_script_in_a_volatile_folder_is_noticed():
    finding = score_of(
        make(r"C:\Python\pythonw.exe", hook=True, name="pythonw.exe",
             startup=r"pythonw.exe C:\Users\pat\AppData\Local\Temp\k.pyw")
    )  # fmt: skip
    assert {"volatile-path", "input-access+persistence"} <= rules_of(finding)


def test_tasks_without_a_command_are_not_merged():
    snapshot = make()
    snapshot.signals["persistence"].records = [
        PersistenceRecord("scheduled_task", name, "(COM handler {1})", "Task Scheduler")
        for name in ("\\A", "\\B")
    ]
    assert {finding.name for finding in evaluate(snapshot)} == {"\\A", "\\B"}


def test_input_access_without_a_known_process_is_kept():
    snapshot = make()
    snapshot.signals["input"].records = [InputIndicator("evdev_open", "/dev/input/event0")]
    assert score_of(snapshot).name == "(unknown program)"


def test_socket_without_an_owner_is_not_scored():
    snapshot = make()
    snapshot.signals["network"].records = [ConnectionRecord("203.0.113.5", 443, "TIME_WAIT")]
    assert evaluate(snapshot) == []


def test_confidence_depends_on_evidence_and_coverage():
    full = make(TEMP_APP, hook=True, online=True)
    same = diff_snapshots(full, make(TEMP_APP, hook=True, online=True))
    assert score_of(full, diff=same).confidence == "high"
    assert score_of(full).confidence == "medium"  # no baseline
    blind = make(TEMP_APP, online=True)
    blind.signals["input"].status = "unsupported"
    finding = score_of(blind)
    assert finding.confidence == "low"
    assert "keyboard access could not be fully checked" in finding.confidence_reason


def test_allowlist_removes_only_what_it_names(tmp_path):
    finding = score_of(
        make(hook=True, online=True, startup=APP), allowlist=allow(tmp_path)
    )
    assert rules_of(finding) == {"persistence", "external-connection"}
    assert {hit.rule for hit in finding.suppressed} == {
        "input-access",
        "input-access+persistence",
        "input-access+external-connection",
    }


def test_allowlist_does_not_cover_an_impostor(tmp_path):
    allowlist = allow(tmp_path)
    assert score_of(make(TEMP_APP, hook=True), allowlist=allowlist).suppressed == []
    hidden = score_of(make(None, hook=True), allowlist=allowlist)
    assert hidden.suppressed == []


@pytest.mark.parametrize(
    ("pattern", "exe", "expected"),
    [
        (r"C:\Apps\*\a.exe", r"c:\apps\1.2\A.EXE", True),
        (r"C:\Apps\v*\a.exe", r"C:\Apps\v1\a.exe", True),
        (r"C:\Apps\*\a.exe", r"C:\Apps\1\2\a.exe", False),
        (r"C:\Apps\*\a.exe", r"C:\Apps\1\..\..\Temp\x\a.exe", False),
        (r"C:\Apps\a.exe", r"C:\Apps\aXexe", False),
        ("/opt/app/a", "/opt/app/a", False),  # a Linux path in a Windows scan
    ],
)
def test_allowlist_paths(tmp_path, pattern, exe, expected):
    [entry] = allow(tmp_path, path=pattern).entries
    assert entry.matches(exe, "windows") is expected


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"justification": ""}, "'justification' is required"),
        ({"justification": "trusted"}, "must explain"),
        ({"justification": None}, "'justification' is required"),
        ({"path": "app.exe"}, "full path"),
        ({"path": r"C:\Apps\*.exe"}, r"may use \*"),
        ({"path": r"C:\**\app.exe"}, r"may use \*"),
        ({"allow": []}, "'allow' must list"),
        ({"allow": ["location"]}, "'allow' must list"),
        ({"allow": "input"}, "'allow' must list"),
        ({"expires": "soon"}, "must be a date"),
        ({"note": "x"}, "unknown field 'note'"),
    ],
)
def test_bad_allowlist_entries_are_rejected(tmp_path, changes, message):
    with pytest.raises(FormatError, match=message):
        allow(tmp_path, **changes)


def test_allowlist_file_shape(tmp_path):
    path = tmp_path / "allow.json"
    for content in ("[]", "{}", '{"version": 2, "entries": []}'):
        path.write_text(content)
        with pytest.raises(FormatError, match="expected"):
            load_allowlist(path)
    entry = json.loads((FIXTURES / "allowlist.json").read_text())["entries"][0]
    path.write_text(json.dumps({"version": 1, "entries": [entry, entry]}))
    with pytest.raises(FormatError, match="duplicate id"):
        load_allowlist(path)


def test_expired_and_risky_entries_warn(tmp_path):
    expired = allow(tmp_path, expires="2026-05-31")
    assert expired.entries == [] and "expired" in expired.warnings[0]
    assert allow(tmp_path, expires="2026-06-01").warnings == []
    script = allow(tmp_path, path=r"C:\Python312\python.exe")
    assert len(script.entries) == 1 and "script host" in script.warnings[0]


def test_empty_allowlist_excuses_nothing():
    assert Allowlist().excuse(APP, "windows", ("input",)) is None


def test_readme_lists_every_rule_and_weight():
    readme = (Path(__file__).parents[1] / "README.md").read_text(encoding="utf-8")
    documented = dict(re.findall(r"^\| `([\w+-]+)` \| ([+-]\d+) \|", readme, re.M))
    assert documented == {rule.id: f"{rule.weight:+d}" for rule in RULES}
