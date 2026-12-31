"""Save a known-good snapshot, load it again, and diff later scans against it."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from collections import defaultdict
from collections.abc import Iterable
from pathlib import Path

from keywatch.classify import is_external, normalize_name, normalize_path
from keywatch.models import (
    INPUT,
    NETWORK,
    PARTIAL,
    PERSISTENCE,
    PROCESSES,
    SIGNALS,
    ConnectionChange,
    Diff,
    FormatError,
    InputChange,
    KeywatchError,
    PathChange,
    PersistenceChange,
    PersistenceRecord,
    ProcessRecord,
    Program,
    Snapshot,
    load_json,
)

UNKNOWN_PROGRAM = "(unknown program)"


def save_baseline(snapshot: Snapshot, path: Path, force: bool = False) -> None:
    """Write a snapshot as JSON, refusing to replace a file unless `force` is set."""
    if path.exists() and not force:
        raise KeywatchError(f"{path} already exists; use --force to replace it")
    write_text(path, json.dumps(snapshot.to_dict(), indent=2) + "\n")


def write_text(path: Path, text: str) -> None:
    """Write a file completely or not at all, readable only by its owner on POSIX."""
    temporary = None
    try:
        descriptor, temporary = tempfile.mkstemp(dir=path.parent, prefix=".keywatch-")
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as file:
            file.write(text)
        os.replace(temporary, path)
    except OSError as exc:
        if temporary:
            Path(temporary).unlink(missing_ok=True)
        raise KeywatchError(f"cannot write {path}: {exc.strerror or exc}") from exc


def load_baseline(path: Path) -> Snapshot:
    """Read and validate a baseline."""
    data = load_json(path)
    try:
        return Snapshot.from_dict(data)
    except FormatError as exc:
        raise FormatError(f"{path}: {exc}") from exc


def file_sha256(path: Path) -> str:
    """Return a file's SHA-256, so a changed baseline can be noticed."""
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError as exc:
        raise KeywatchError(f"cannot read {path}: {exc.strerror or exc}") from exc


class _KnownPrograms:
    """The programs in a baseline, looked up by name and then path."""

    def __init__(self, platform: str) -> None:
        self._platform = platform
        self._paths: defaultdict[str, dict[str | None, str | None]] = defaultdict(dict)

    def add(self, name: str, exe: str | None) -> None:
        self._entry(name)[self._path(exe)] = exe

    def __contains__(self, program: tuple[str, str | None]) -> bool:
        name, exe = program
        known = self._paths.get(normalize_name(name, self._platform), {})
        return self._path(exe) in known

    def has_name(self, name: str) -> bool:
        return normalize_name(name, self._platform) in self._paths

    def visible_paths(self, name: str) -> list[str]:
        """Return the paths known for a name, as they were written."""
        return sorted(path for path in self._entry(name).values() if path)

    def _entry(self, name: str) -> dict[str | None, str | None]:
        return self._paths[normalize_name(name, self._platform)]

    def _path(self, exe: str | None) -> str | None:
        return normalize_path(exe, self._platform) if exe else None


def group_programs(processes: Iterable[ProcessRecord], platform: str) -> list[Program]:
    """Merge processes that run the same executable."""
    groups: dict[tuple[str, str | None], list[ProcessRecord]] = defaultdict(list)
    for process in processes:
        exe = normalize_path(process.exe, platform) if process.exe else None
        groups[normalize_name(process.name, platform), exe].append(process)
    return [
        Program(
            group[0].name,
            group[0].exe,
            sorted(process.pid for process in group),
            sorted({process.user for process in group if process.user}),
        )
        for group in groups.values()
    ]


def owner_of(snapshot: Snapshot, pid: int | None) -> tuple[str, str | None]:
    """Return the name and path of the process behind a PID."""
    process = snapshot.process_map().get(pid) if pid is not None else None
    return (process.name, process.exe) if process else (UNKNOWN_PROGRAM, None)


def diff_snapshots(baseline: Snapshot, current: Snapshot) -> Diff:
    """Return what `current` has that `baseline` does not.

    PIDs change on every start, so programs are matched by name and path. A signal
    that either snapshot could not collect is skipped, not reported as all new.
    """
    if baseline.host.platform != current.host.platform:
        raise KeywatchError(
            f"the baseline is from {baseline.host.platform} but this scan is from"
            f" {current.host.platform}; they cannot be compared"
        )
    diff = Diff()
    _note_differences(baseline, current, diff)
    for signal in SIGNALS:
        before, after = baseline.signals[signal], current.signals[signal]
        if not (before.usable and after.usable):
            side = "scan" if before.usable else "baseline"
            status = after.status if before.usable else before.status
            diff.notes.append(f"{signal} not compared: the {side} has no data ({status})")
            continue
        diff.compared.append(signal)
        if before.status == PARTIAL:
            diff.notes.append(
                f"the baseline's {signal} data was incomplete, so some items may only"
                " look new"
            )
    if PROCESSES in diff.compared:
        _diff_processes(baseline, current, diff)
    if INPUT in diff.compared:
        _diff_input(baseline, current, diff)
    if PERSISTENCE in diff.compared:
        _diff_persistence(baseline, current, diff)
    if NETWORK in diff.compared:
        _diff_connections(baseline, current, diff)
    return diff


def _note_differences(baseline: Snapshot, current: Snapshot, diff: Diff) -> None:
    if baseline.host.hostname.lower() != current.host.hostname.lower():
        diff.notes.append(
            f"the baseline is from another computer ({baseline.host.hostname})"
        )
    if baseline.host.elevated != current.host.elevated:
        diff.notes.append(
            "the baseline and this scan ran with different privileges, so programs"
            " hidden from one of them may look new"
        )


def _diff_processes(baseline: Snapshot, current: Snapshot, diff: Diff) -> None:
    platform = current.host.platform
    known = _KnownPrograms(platform)
    for process in baseline.records(PROCESSES):
        known.add(process.name, process.exe)
    for program in group_programs(current.records(PROCESSES), platform):
        if (program.name, program.exe) in known:
            continue
        if not known.has_name(program.name):
            diff.new_processes.append(program)
            continue
        old_paths = known.visible_paths(program.name)
        if program.exe and old_paths:
            diff.path_changes.append(
                PathChange(program.name, old_paths, program.exe, program.pids)
            )
        else:  # The path was hidden in one snapshot, so nothing can be concluded.
            diff.uncomparable.append(program)


def _diff_input(baseline: Snapshot, current: Snapshot, diff: Diff) -> None:
    known: defaultdict[str, _KnownPrograms] = defaultdict(
        lambda: _KnownPrograms(current.host.platform)
    )
    for indicator in baseline.records(INPUT):
        known[indicator.kind].add(*owner_of(baseline, indicator.pid))
    for indicator in current.records(INPUT):
        owner = owner_of(current, indicator.pid)
        if owner not in known[indicator.kind]:
            diff.new_input.append(
                InputChange(*owner, indicator.pid, indicator.kind, indicator.detail)
            )


def _diff_persistence(baseline: Snapshot, current: Snapshot, diff: Diff) -> None:
    def identity(entry: PersistenceRecord) -> tuple[str, str, str]:
        return entry.kind, entry.location.lower(), entry.name.lower()

    # One name can hold several commands, such as a task with two actions.
    known: defaultdict[tuple[str, str, str], list[str]] = defaultdict(list)
    for entry in baseline.records(PERSISTENCE):
        known[identity(entry)].append(entry.command)
    for entry in current.records(PERSISTENCE):
        commands = known.get(identity(entry))
        if commands is None:
            diff.new_persistence.append(entry)
        elif entry.command not in commands:
            diff.changed_persistence.append(
                PersistenceChange(
                    entry.kind,
                    entry.name,
                    entry.location,
                    " ; ".join(commands),
                    entry.command,
                )
            )


def _diff_connections(baseline: Snapshot, current: Snapshot, diff: Diff) -> None:
    platform = current.host.platform
    before, after = baseline.process_map(), current.process_map()
    networked = _KnownPrograms(platform)
    destinations: defaultdict[tuple[str, str, int], _KnownPrograms] = defaultdict(
        lambda: _KnownPrograms(platform)
    )
    for item in baseline.records(NETWORK):
        if is_external(item.remote_ip):
            process = before.get(item.pid)
            owner = (process.name, process.exe) if process else (UNKNOWN_PROGRAM, None)
            networked.add(*owner)
            destinations[item.protocol, item.remote_ip, item.remote_port].add(*owner)
    for item in current.records(NETWORK):
        if not is_external(item.remote_ip):
            continue
        process = after.get(item.pid)
        owner = (process.name, process.exe) if process else (UNKNOWN_PROGRAM, None)
        known = destinations[item.protocol, item.remote_ip, item.remote_port]
        if owner in known:
            continue
        known.add(*owner)  # Report several sockets to one destination once.
        diff.new_connections.append(
            ConnectionChange(
                *owner,
                item.pid,
                item.remote_ip,
                item.remote_port,
                item.protocol,
                item.status,
                first_external=owner not in networked,
            )
        )
