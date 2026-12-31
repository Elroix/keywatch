"""Input-access indicators: which programs could be reading the keyboard.

Only the fact that a device is open is recorded. Devices are never opened and no
keystroke is ever read.
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable, Iterable

import psutil

from keywatch.collectors.base import BaseCollector, UnsupportedCollector
from keywatch.models import DENIED, INPUT, PARTIAL, InputIndicator, SignalResult

_DEVICES = (
    ("evdev_open", re.compile(r"/dev/input/event\d+")),
    ("hidraw_open", re.compile(r"/dev/hidraw\d+")),
)


def open_files_of(pid: int) -> list[str]:
    """Return the targets of a Linux process's file descriptors.

    psutil's open_files() leaves out device files, so this reads /proc directly.
    """
    folder = f"/proc/{pid}/fd"
    targets = []
    for descriptor in os.listdir(folder):
        try:
            targets.append(os.readlink(f"{folder}/{descriptor}"))
        except FileNotFoundError:
            continue  # Closed while we were looking.
    return targets


class LinuxInputCollector(BaseCollector):
    """Finds processes holding /dev/input/event* or /dev/hidraw* open."""

    signal = INPUT

    def __init__(
        self,
        list_pids: Callable[[], Iterable[int]] = psutil.pids,
        list_open_files: Callable[[int], Iterable[str]] = open_files_of,
    ) -> None:
        self._list_pids = list_pids
        self._list_open_files = list_open_files

    def _gather(self, result: SignalResult) -> None:
        checked = denied = 0
        for pid in self._list_pids():
            try:
                targets = sorted(set(self._list_open_files(pid)))
            except PermissionError:
                denied += 1
                continue
            except (FileNotFoundError, ProcessLookupError):
                continue
            checked += 1
            for target in targets:
                for kind, pattern in _DEVICES:
                    if pattern.fullmatch(target):
                        result.records.append(InputIndicator(kind, target, pid))
        if denied:
            result.status = PARTIAL if checked else DENIED
            result.issues.append(f"access denied to the open files of {denied} processes")


def input_collector(platform: str) -> BaseCollector:
    """Return the input collector for a platform."""
    if platform == "linux":
        return LinuxInputCollector()
    if platform == "windows":
        reason = (
            "Windows has no documented user-mode way to list other programs' keyboard"
            " hooks or raw input, so keyboard access was NOT checked"
        )
    else:
        reason = "keyboard access is not checked on macOS"
    return UnsupportedCollector(INPUT, reason)
