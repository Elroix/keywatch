"""The command line and its reports, end to end on fixtures."""

import json

import pytest

import keywatch.collectors
from conftest import FIXTURES
from keywatch.cli import main
from keywatch.collectors.base import UnsupportedCollector
from keywatch.models import SIGNALS, ProcessRecord
from keywatch.report import Report, _safe, render_markdown
from keywatch.rules import evaluate


@pytest.fixture
def run(capsys):
    """Run the CLI and return its exit code, stdout and stderr."""

    def invoke(*args):
        try:
            code = main([str(arg) for arg in args])
        except SystemExit as exc:
            code = exc.code
        captured = capsys.readouterr()
        return code, captured.out, captured.err

    return invoke


@pytest.fixture
def baseline(run, tmp_path):
    """Create a baseline from a fixture through the CLI."""

    def create(name):
        path = tmp_path / f"{name}.json"
        assert run("baseline", "--fixture-dir", FIXTURES / name, "--output", path)[0] == 0
        return path

    return create


def test_suspicious_scan_as_json(run, baseline):
    code, out, _ = run(
        "scan", "--json", "--fixture-dir", FIXTURES / "windows_suspicious",
        "--baseline", baseline("windows_clean"), "--allowlist", FIXTURES / "allowlist.json",
    )  # fmt: skip
    report = json.loads(out)
    assert code == report["exit_code"] == 2
    assert report["summary"] == {
        "risk_counts": {"high": 1, "medium": 0, "low": 1, "info": 4},
        "allowlisted_programs": 2,
    }
    assert report["findings"][0]["name"] == "svchost.exe"
    assert len(report["baseline"]["sha256"]) == 64
    diff = report["diff"]
    excused = {p["name"]: p["allowlisted_by"] for p in diff["new_processes"]}
    assert excused == {"support.exe": "contoso-support", "notes.exe": None}
    startup = {e["name"]: e["allowlisted_by"] for e in diff["new_persistence"]}
    assert startup == {"Contoso Support": "contoso-support", "Windows Update Service": None}
    sockets = {c["name"]: c["allowlisted_by"] for c in diff["new_connections"]}
    assert sockets["support.exe"] == "contoso-support" and sockets["svchost.exe"] is None
    assert report["blind_spots"]


def test_suspicious_scan_as_markdown(run, baseline):
    args = ("scan", "--fixture-dir", FIXTURES / "linux_suspicious",
            "--baseline", baseline("linux_clean"))  # fmt: skip
    code, out, _ = run(*args)
    assert code == 2
    assert "| HIGH | 100 | high | kworker |" in out
    assert "What keywatch cannot see" in out and "Kernel-level rootkits" in out
    assert "Next steps:" in out
    explicit = run(*args, "--markdown")[1]
    assert explicit.count("\n") == out.count("\n")


def test_clean_scan(run, baseline):
    code, out, _ = run(
        "scan", "--fixture-dir", FIXTURES / "linux_clean",
        "--baseline", baseline("linux_clean"),
    )  # fmt: skip
    assert code == 0
    assert "No changes" in out and "does not prove the computer is clean" in out


def test_denied_scan_is_incomplete_not_clean(run, baseline):
    code, out, _ = run(
        "scan", "--fixture-dir", FIXTURES / "windows_denied",
        "--baseline", baseline("windows_clean"),
    )  # fmt: skip
    assert code == 3
    assert "**Incomplete.**" in out and "| input | denied | 0 |" in out


def test_scan_without_a_baseline(run):
    code, out, _ = run("scan", "--fixture-dir", FIXTURES / "linux_suspicious", "--json")
    report = json.loads(out)
    assert code == 2 and report["diff"] is None and report["baseline"] is None
    assert any("no baseline" in note for note in report["notes"])


def test_output_file(run, tmp_path):
    path = tmp_path / "report.md"
    code, out, err = run("scan", "--fixture-dir", FIXTURES / "linux_clean", "--output", path)
    assert (code, out) == (0, "") and "Saved" in err
    assert path.read_text(encoding="utf-8").startswith("# keywatch report")


def test_baseline_warns_if_already_suspicious(run, tmp_path):
    code, _, err = run(
        "baseline", "--fixture-dir", FIXTURES / "linux_suspicious",
        "--output", tmp_path / "b.json",
    )  # fmt: skip
    assert code == 0 and "already suspicious: 'kworker'" in err


@pytest.mark.parametrize(
    ("args", "message"),
    [
        ([], "required"),
        (["scan", "--json", "--markdown"], "not allowed with"),
        (["scan", "--nope"], "unrecognized"),
        (["scan", "--baseline", "missing.json"], "cannot read"),
        (["scan", "--allowlist", "missing.json"], "cannot read"),
        (["scan", "--fixture-dir", "missing"], "not found"),
    ],
)
def test_errors_exit_1(run, args, message):
    code, out, err = run(*args)
    assert (code, out) == (1, "") and message in err


def test_errors_do_not_look_like_findings(run, baseline):
    path = baseline("windows_clean")
    again = run("baseline", "--fixture-dir", FIXTURES / "windows_clean", "--output", path)
    assert again[0] == 1 and "--force" in again[2]
    other = run("scan", "--fixture-dir", FIXTURES / "linux_clean", "--baseline", path)
    assert other[0] == 1 and "cannot be compared" in other[2]


def test_live_mode_uses_the_live_collectors(run, monkeypatch):
    stubs = [UnsupportedCollector(signal, "stub") for signal in SIGNALS]
    monkeypatch.setattr(keywatch.collectors, "live_collectors", lambda platform: stubs)
    code, out, _ = run("scan", "--json")
    report = json.loads(out)
    assert (code, report["source"]) == (3, "live")


def test_hostile_names_cannot_change_the_report(snapshot):
    scan = snapshot("linux_clean")
    name = "x|y<img src=a>\x1b[2J\u202e[z](http://e.test)`*\n# hi"
    scan.signals["processes"].records.append(ProcessRecord(9, name, "/tmp/x"))
    text = render_markdown(Report(scan, evaluate(scan)))
    assert "\x1b" not in text and "\u202e" not in text and "\n# hi" not in text
    assert "<img" not in text.replace("\\<img", "") and "](http://" not in text
    assert "x\\|y" in text


def test_escaping_leaves_normal_text_readable():
    assert _safe(r"C:\Program Files\my_app\a.exe") == r"C:\Program Files\my_app\a.exe"
    assert _safe(r"C:\_x_\*") == r"C:\\\_x\_\\\*"
    assert _safe("www.e.test") == r"www\.e.test"
