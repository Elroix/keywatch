"""Collectors that replay JSON files, so a scan can run without touching the OS."""

from __future__ import annotations

from pathlib import Path

from keywatch.collectors.base import BaseCollector
from keywatch.models import (
    ERROR,
    SIGNALS,
    FormatError,
    HostInfo,
    KeywatchError,
    SignalResult,
    load_json,
    parse_host,
)


class FixtureCollector(BaseCollector):
    """Replays `<signal>.json` from a fixture directory."""

    def __init__(self, signal: str, directory: Path) -> None:
        self.signal = signal  # type: ignore[misc]
        self._path = directory / f"{signal}.json"

    def _gather(self, result: SignalResult) -> None:
        if not self._path.exists():
            result.status = ERROR
            result.issues.append(f"the fixture has no {self._path.name}")
            return
        try:
            loaded = SignalResult.from_dict(self.signal, load_json(self._path))
        except KeywatchError as exc:
            raise FormatError(f"{self._path}: {exc}") from exc
        result.status = loaded.status
        result.issues = loaded.issues
        result.records = loaded.records


def fixture_collectors(directory: Path) -> tuple[HostInfo, list[BaseCollector]]:
    """Return the host description and collectors for a fixture directory."""
    if not directory.is_dir():
        raise KeywatchError(f"fixture directory not found: {directory}")
    host = parse_host(load_json(directory / "host.json"))
    return host, [FixtureCollector(signal, directory) for signal in SIGNALS]
