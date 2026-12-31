"""Persistence collectors: what is configured to start on its own.

Everything here is read-only. Each source is a function with injectable inputs,
so the parsing can be tested without a registry or a task scheduler.
"""

from __future__ import annotations

import os
import re
import subprocess
import xml.etree.ElementTree as ET
from collections.abc import Callable, Iterable, Iterator
from functools import partial
from pathlib import Path
from typing import Any

from keywatch.collectors.base import (
    AccessDenied,
    BaseCollector,
    SourcesCollector,
    UnsupportedCollector,
)
from keywatch.models import PERSISTENCE, PersistenceRecord

_RUN = r"Software\Microsoft\Windows\CurrentVersion\Run"
_RUN_32 = r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"
RUN_KEYS = [
    ("HKCU", _RUN),
    ("HKCU", _RUN + "Once"),
    ("HKLM", _RUN),
    ("HKLM", _RUN + "Once"),
    ("HKLM", _RUN_32),
    ("HKLM", _RUN_32 + "Once"),
]


def registry_run_entries(winreg: Any, hive: str, key: str) -> Iterator[PersistenceRecord]:
    """Read one Run or RunOnce registry key. A missing key has no entries."""
    root = winreg.HKEY_CURRENT_USER if hive == "HKCU" else winreg.HKEY_LOCAL_MACHINE
    try:
        handle = winreg.OpenKey(root, key)
    except FileNotFoundError:
        return
    with handle:
        for index in range(winreg.QueryInfoKey(handle)[1]):
            name, value, _ = winreg.EnumValue(handle, index)
            yield PersistenceRecord(
                "registry_run",
                name or "(default)",
                os.path.expandvars(str(value)),
                f"{hive}\\{key}",
            )


def folder_entries(
    kind: str, folder: Path, pattern: str, read_command: Callable[[Path], str] = str
) -> Iterator[PersistenceRecord]:
    """List the files in a startup folder. A missing folder has no entries."""
    try:
        paths = sorted(folder.iterdir())
    except (FileNotFoundError, NotADirectoryError):
        return
    for path in paths:
        if path.match(pattern) and path.name.lower() != "desktop.ini" and path.is_file():
            yield PersistenceRecord(kind, path.name, read_command(path), str(folder))


def scheduled_task_entries(
    run: Callable[..., Any] = subprocess.run,
) -> Iterator[PersistenceRecord]:
    """List Windows scheduled tasks with the built-in, read-only schtasks query."""
    # The full path keeps a planted schtasks.exe from being run instead.
    tool = os.path.join(
        os.environ.get("SystemRoot", r"C:\Windows"), "System32", "schtasks.exe"
    )
    completed = run(
        [tool, "/query", "/xml", "ONE"], capture_output=True, timeout=60, check=False
    )
    if completed.returncode != 0:
        raise AccessDenied("schtasks could not list the scheduled tasks")
    yield from parse_scheduled_tasks(completed.stdout.decode("oem", "replace"))


def parse_scheduled_tasks(xml: str) -> Iterator[PersistenceRecord]:
    """Parse `schtasks /query /xml ONE`, which names each task in a comment."""
    # The declared encoding is wrong when the output is captured, so drop it.
    xml = re.sub(r"^\s*<\?xml[^>]*\?>", "", xml.lstrip("\ufeff"))
    parser = ET.XMLParser(target=ET.TreeBuilder(insert_comments=True))
    name = "(unnamed task)"
    for element in ET.fromstring(xml, parser=parser):
        if element.tag is ET.Comment:
            name = (element.text or "").strip()
            continue
        for action in element.findall("{*}Actions/*"):
            program = os.path.expandvars(action.findtext("{*}Command", "")).strip('" ')
            if program:
                arguments = action.findtext("{*}Arguments", "")
                command = f'"{program}" {os.path.expandvars(arguments)}'.strip()
            else:
                command = f"(COM handler {action.findtext('{*}ClassId', 'unknown')})"
            yield PersistenceRecord("scheduled_task", name, command, "Task Scheduler")


def first_setting(path: Path, setting: str) -> str:
    """Return the first `setting=value` from a .desktop or systemd unit file."""
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        key, separator, value = line.partition("=")
        if separator and key.strip() == setting:
            return value.strip()
    return ""


def cron_entries(path: Path) -> Iterator[PersistenceRecord]:
    """Read a system crontab, whose lines are a schedule, a user and a command."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return
    for line in text.splitlines():
        entry = re.match(r"\s*(?:@\w+|(?:[\d*][^\s=]*\s+){3}\S+\s+\S+)\s+\S+\s+(.+)", line)
        if entry:
            command = entry.group(1).strip()
            yield PersistenceRecord("cron", command[:60], command, str(path))


def cron_folder_entries(folder: Path) -> Iterator[PersistenceRecord]:
    """Read every crontab in a folder such as /etc/cron.d."""
    try:
        paths = sorted(folder.iterdir())
    except FileNotFoundError:
        return
    for path in paths:
        if path.is_file() and not path.name.startswith("."):
            yield from cron_entries(path)


def windows_sources() -> dict[str, Callable[[], Iterable[PersistenceRecord]]]:
    """Return the live Windows sources."""
    import winreg

    sources: dict[str, Callable[[], Iterable[PersistenceRecord]]] = {
        f"{hive}\\{key}": partial(registry_run_entries, winreg, hive, key)
        for hive, key in RUN_KEYS
    }
    for variable in ("APPDATA", "ProgramData"):
        if variable in os.environ:
            folder = Path(
                os.environ[variable], r"Microsoft\Windows\Start Menu\Programs\Startup"
            )
            sources[str(folder)] = partial(folder_entries, "startup_folder", folder, "*")
    sources["scheduled tasks"] = scheduled_task_entries
    return sources


def linux_sources() -> dict[str, Callable[[], Iterable[PersistenceRecord]]]:
    """Return the live Linux sources."""
    config = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    exec_line = partial(first_setting, setting="Exec")
    exec_start = partial(first_setting, setting="ExecStart")
    sources: dict[str, Callable[[], Iterable[PersistenceRecord]]] = {}
    for folder in (config / "autostart", Path("/etc/xdg/autostart")):
        sources[str(folder)] = partial(
            folder_entries, "autostart", folder, "*.desktop", exec_line
        )
    for folder in (config / "systemd/user", Path("/etc/systemd/system")):
        sources[str(folder)] = partial(
            folder_entries, "systemd_unit", folder, "*.service", exec_start
        )
    sources["/etc/crontab"] = partial(cron_entries, Path("/etc/crontab"))
    sources["/etc/cron.d"] = partial(cron_folder_entries, Path("/etc/cron.d"))
    return sources


class PersistenceCollector(SourcesCollector):
    """Lists startup entries and scheduled tasks."""

    signal = PERSISTENCE


def persistence_collector(platform: str) -> BaseCollector:
    """Return the persistence collector for a platform."""
    if platform == "windows":
        return PersistenceCollector(windows_sources())
    if platform == "linux":
        return PersistenceCollector(linux_sources())
    return UnsupportedCollector(PERSISTENCE, "startup items are not checked on macOS")
