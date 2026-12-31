"""Collectors, using fakes in place of the operating system."""

import subprocess
import sys
from collections import namedtuple
from contextlib import nullcontext
from functools import partial
from types import SimpleNamespace

import psutil
import pytest

from keywatch.collectors import input_collector, persistence_collector
from keywatch.collectors.base import AccessDenied, BaseCollector
from keywatch.collectors.input_collector import LinuxInputCollector
from keywatch.collectors.persistence_collector import (
    PersistenceCollector,
    cron_entries,
    first_setting,
    folder_entries,
    parse_scheduled_tasks,
    registry_run_entries,
    scheduled_task_entries,
)
from keywatch.collectors.psutil_collector import ConnectionCollector, ProcessCollector
from keywatch.models import (
    FormatError,
    InputIndicator,
    KeywatchError,
    PersistenceRecord,
)

Address = namedtuple("Address", "ip port")


class FakeProcess:
    """Behaves like psutil.Process. An exception as a value is raised."""

    def __init__(self, pid, name="app", exe="/usr/bin/app", username="sam", ppid=1):
        self.pid = pid
        self._values = {"name": name, "exe": exe, "username": username, "ppid": ppid}

    def oneshot(self):
        return nullcontext()

    def __getattr__(self, field):
        def getter():
            value = self._values[field]
            if isinstance(value, Exception):
                raise value
            return value

        return getter


def processes(*fakes, parents=None):
    return ProcessCollector(lambda: fakes, lambda: parents or {}).collect()


def test_process_fields():
    result = processes(FakeProcess(7), FakeProcess(8, ppid=1), parents={7: 5})
    first, second = result.records
    assert (first.pid, first.name, first.exe, first.user) == (7, "app", "/usr/bin/app", "sam")
    assert (first.ppid, second.ppid) == (5, 1)  # from the map, then from the process
    assert result.status == "ok"


def test_process_access_denied_keeps_the_process():
    denied = psutil.AccessDenied(8)
    result = processes(FakeProcess(7), FakeProcess(8, exe=denied, username=denied))
    assert result.status == "partial"
    assert result.records[1].name == "app"
    assert result.records[1].exe is None and result.records[1].user is None
    assert result.issues == ["access denied to some details of 1 processes"]


def test_process_without_a_path_is_not_a_refusal():
    result = processes(FakeProcess(2, name="kthreadd", exe=""))
    assert result.records[0].exe is None
    assert result.status == "ok"


def test_process_that_ends_during_the_scan_is_skipped():
    result = processes(FakeProcess(7, name=psutil.NoSuchProcess(7)), FakeProcess(8))
    assert [process.pid for process in result.records] == [8]


def connection(pid, remote, status="ESTABLISHED", kind=1):
    return SimpleNamespace(pid=pid, raddr=remote, status=status, type=kind)


def test_connections():
    result = ConnectionCollector(
        lambda kind: [
            connection(5, Address("203.0.113.5", 443)),
            connection(5, ()),  # listening
            connection(0, Address("203.0.113.6", 443), "TIME_WAIT"),
            connection(6, Address("203.0.113.7", 53), "NONE", kind=2),
        ]
    ).collect()
    assert [(c.pid, c.remote_port, c.protocol) for c in result.records] == [
        (5, 443, "tcp"),
        (None, 443, "tcp"),
        (6, 53, "udp"),
    ]
    assert result.status == "ok"


def test_connection_with_a_hidden_owner_is_partial():
    result = ConnectionCollector(
        lambda kind: [connection(None, Address("203.0.113.5", 443))]
    ).collect()
    assert result.status == "partial"


def test_connections_access_denied():
    def refuse(kind):
        raise psutil.AccessDenied()

    result = ConnectionCollector(refuse).collect()
    assert (result.status, result.records) == ("denied", [])


def test_unexpected_failure_is_reported_not_raised():
    def fail(kind):
        raise RuntimeError("boom")

    result = ConnectionCollector(fail).collect()
    assert result.status == "error"
    assert "RuntimeError: boom" in result.issues[0]


def test_linux_input_devices():
    files = {
        1: ["/dev/input/event3", "/dev/input/event3", "/dev/null"],
        2: ["/dev/input/mice", "/home/sam/dev/input/event3", "/dev/input/event3 x"],
        3: ["/dev/hidraw0"],
    }
    result = LinuxInputCollector(lambda: files, files.__getitem__).collect()
    assert result.records == [
        InputIndicator("evdev_open", "/dev/input/event3", 1),
        InputIndicator("hidraw_open", "/dev/hidraw0", 3),
    ]
    assert result.status == "ok"


@pytest.mark.parametrize(
    ("denied", "status"), [({2}, "partial"), ({1, 2}, "denied"), (set(), "ok")]
)
def test_linux_input_access_denied(denied, status):
    def open_files(pid):
        if pid in denied:
            raise PermissionError
        if pid == 3:
            raise FileNotFoundError  # the process ended
        return ["/dev/input/event0"]

    result = LinuxInputCollector(lambda: [1, 2, 3], open_files).collect()
    assert result.status == status
    assert len(result.records) == 2 - len(denied)


@pytest.mark.parametrize("platform", ["windows", "macos"])
def test_unsupported_input_says_so(platform):
    result = input_collector.input_collector(platform).collect()
    assert result.status == "unsupported"
    assert "not checked" in result.issues[0].lower()


class FakeWinreg:
    """The parts of winreg that the collector uses."""

    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE = "HKCU", "HKLM"

    def __init__(self, keys):
        self._keys = keys

    def OpenKey(self, root, key):
        value = self._keys.get(root)
        if value is None:
            raise FileNotFoundError
        if isinstance(value, Exception):
            raise value
        return nullcontext(value)

    def QueryInfoKey(self, handle):
        return 0, len(handle.enter_result), 0

    def EnumValue(self, handle, index):
        return (*handle.enter_result[index], 1)


def test_registry_run_keys():
    winreg = FakeWinreg({"HKCU": [("App", r"C:\a.exe"), ("", "b.exe")]})
    records = list(registry_run_entries(winreg, "HKCU", "Run"))
    assert records == [
        PersistenceRecord("registry_run", "App", r"C:\a.exe", r"HKCU\Run"),
        PersistenceRecord("registry_run", "(default)", "b.exe", r"HKCU\Run"),
    ]
    assert list(registry_run_entries(winreg, "HKLM", "Run")) == []


def test_one_denied_source_does_not_lose_the_others():
    winreg = FakeWinreg({"HKCU": [("App", "a.exe")], "HKLM": PermissionError()})
    result = PersistenceCollector(
        {
            "user": partial(registry_run_entries, winreg, "HKCU", "Run"),
            "machine": partial(registry_run_entries, winreg, "HKLM", "Run"),
        }
    ).collect()
    assert result.status == "partial"
    assert [record.name for record in result.records] == ["App"]
    assert result.issues == ["machine: access denied"]


def test_every_source_denied():
    def refuse():
        raise AccessDenied

    assert PersistenceCollector({"a": refuse, "b": refuse}).collect().status == "denied"


TASKS = """<?xml version="1.0" encoding="UTF-16"?>
<Tasks>
  <!-- \\Backup -->
  <Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
    <Actions><Exec><Command>"C:\\Program Files\\B\\b.exe"</Command><Arguments>/q</Arguments></Exec></Actions>
  </Task>
  <!-- \\Com -->
  <Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
    <Actions><ComHandler><ClassId>{1}</ClassId></ComHandler></Actions>
  </Task>
</Tasks>"""


def test_scheduled_tasks():
    records = list(parse_scheduled_tasks(TASKS))
    assert [(r.name, r.command) for r in records] == [
        ("\\Backup", '"C:\\Program Files\\B\\b.exe" /q'),
        ("\\Com", "(COM handler {1})"),
    ]


def test_scheduled_tasks_refused():
    completed = subprocess.CompletedProcess([], 1, b"", b"")
    with pytest.raises(AccessDenied):
        list(scheduled_task_entries(lambda *args, **kwargs: completed))


@pytest.mark.skipif(sys.platform != "win32", reason="uses the Windows code page")
def test_scheduled_tasks_query_is_read_only():
    calls = []

    def run(command, **kwargs):
        calls.append(command)
        return subprocess.CompletedProcess(command, 0, TASKS.encode("oem"), b"")

    assert len(list(scheduled_task_entries(run))) == 2
    assert calls[0][1:] == ["/query", "/xml", "ONE"]


def test_startup_folders_and_crontabs(tmp_path):
    (tmp_path / "app.desktop").write_text("[Desktop Entry]\nName=App\nExec=/opt/app -q\n")
    (tmp_path / "desktop.ini").write_text("")
    crontab = tmp_path / "crontab"
    crontab.write_text(
        "# 1 comment\nSHELL=/bin/sh\n17 * * * * root run-parts /etc/x\n@reboot sam /tmp/x\n"
    )
    read = partial(first_setting, setting="Exec")
    entries = list(folder_entries("autostart", tmp_path, "*.desktop", read))
    assert [(e.name, e.command) for e in entries] == [("app.desktop", "/opt/app -q")]
    assert {e.name for e in folder_entries("x", tmp_path, "*")} == {"app.desktop", "crontab"}
    assert [e.command for e in cron_entries(crontab)] == ["run-parts /etc/x", "/tmp/x"]
    assert list(folder_entries("x", tmp_path / "missing", "*")) == []
    assert list(cron_entries(tmp_path / "missing")) == []


def test_macos_persistence_is_a_stub():
    assert persistence_collector.persistence_collector("macos").collect().status == "unsupported"


def test_base_collector_is_abstract():
    with pytest.raises(TypeError):
        BaseCollector()


def test_fixture_directory_problems(tmp_path):
    from keywatch.collectors import take_snapshot

    with pytest.raises(KeywatchError, match="not found"):
        take_snapshot(tmp_path / "missing")
    (tmp_path / "host.json").write_text('{"platform": "linux", "hostname": "h"}')
    snapshot = take_snapshot(tmp_path)
    assert {result.status for result in snapshot.signals.values()} == {"error"}
    (tmp_path / "network.json").write_text('{"records": [{"remote_adress": "x"}]}')
    with pytest.raises(FormatError, match="network.json.*unknown field 'remote_adress'"):
        take_snapshot(tmp_path)
