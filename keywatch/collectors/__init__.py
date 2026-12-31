"""Collectors, and the functions that turn them into a snapshot."""

from __future__ import annotations

import os
import platform as platform_module
import sys
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path

from keywatch.collectors.base import BaseCollector
from keywatch.collectors.fixture_collector import fixture_collectors
from keywatch.models import HostInfo, Snapshot


def take_snapshot(fixture_dir: Path | None = None) -> Snapshot:
    """Collect every signal from a fixture directory, or from this computer."""
    if fixture_dir is not None:
        host, collectors = fixture_collectors(fixture_dir)
        return collect(host, collectors, "fixture")
    host = current_host()
    return collect(host, live_collectors(host.platform), "live")


def collect(host: HostInfo, collectors: Iterable[BaseCollector], source: str) -> Snapshot:
    """Run the collectors and assemble their results."""
    created_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    results = [collector.collect() for collector in collectors]
    return Snapshot(host, created_at, source, {r.signal: r for r in results})


def live_collectors(platform: str) -> list[BaseCollector]:
    """Return the collectors for a real computer."""
    # Imported late, so replaying fixtures works without psutil.
    from keywatch.collectors.input_collector import input_collector
    from keywatch.collectors.persistence_collector import persistence_collector
    from keywatch.collectors.psutil_collector import (
        ConnectionCollector,
        ProcessCollector,
    )

    return [
        ProcessCollector(),
        input_collector(platform),
        persistence_collector(platform),
        ConnectionCollector(),
    ]


def current_host() -> HostInfo:
    """Describe the computer keywatch is running on."""
    name = {"win32": "windows", "darwin": "macos"}.get(sys.platform, "linux")
    return HostInfo(name, platform_module.node(), _is_elevated())


def _is_elevated() -> bool | None:
    try:
        if sys.platform == "win32":
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except (AttributeError, OSError):
        return None
