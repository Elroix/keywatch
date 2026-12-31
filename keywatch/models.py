"""Data structures shared by every module, and strict JSON loading for them."""

from __future__ import annotations

import json
from dataclasses import MISSING, asdict, dataclass, field, fields
from pathlib import Path
from typing import Any, TypeVar, get_type_hints

SCHEMA_VERSION = 1

# The four kinds of telemetry, in report order.
PROCESSES = "processes"
INPUT = "input"
PERSISTENCE = "persistence"
NETWORK = "network"
SIGNALS = (PROCESSES, INPUT, PERSISTENCE, NETWORK)

# How completely a signal was collected.
OK = "ok"
PARTIAL = "partial"  # some records, but something was hidden
DENIED = "denied"
UNSUPPORTED = "unsupported"
ERROR = "error"
STATUSES = (OK, PARTIAL, DENIED, UNSUPPORTED, ERROR)
USABLE = (OK, PARTIAL)

PLATFORMS = ("windows", "linux", "macos")

# How each kind of indicator is described in a report. Only the first two are
# collected live. The rest can be supplied through a fixture, for example from
# an EDR export.
INPUT_KINDS = {
    "evdev_open": "has a raw input device open",
    "hidraw_open": "has a raw USB/Bluetooth HID device open",
    "low_level_keyboard_hook": "has a system-wide keyboard hook",
    "raw_input": "receives raw keyboard input in the background",
    "key_state_polling": "repeatedly polls the state of keys",
}

T = TypeVar("T")


class KeywatchError(Exception):
    """An expected failure with a message suitable for the user."""


class FormatError(KeywatchError):
    """A baseline, fixture or allowlist file is not in the expected format."""


@dataclass(frozen=True)
class ProcessRecord:
    """One running process. `exe` and `user` are None when the OS hid them."""

    pid: int
    name: str
    exe: str | None = None
    user: str | None = None
    ppid: int | None = None


@dataclass(frozen=True)
class InputIndicator:
    """A sign that a process can read input. Never contains any input."""

    kind: str
    detail: str
    pid: int | None = None


@dataclass(frozen=True)
class PersistenceRecord:
    """Something configured to start on its own."""

    kind: str
    name: str
    command: str
    location: str


@dataclass(frozen=True)
class ConnectionRecord:
    """A socket with a remote address."""

    remote_ip: str
    remote_port: int
    status: str
    pid: int | None = None
    protocol: str = "tcp"


RECORD_TYPES: dict[str, type] = {
    PROCESSES: ProcessRecord,
    INPUT: InputIndicator,
    PERSISTENCE: PersistenceRecord,
    NETWORK: ConnectionRecord,
}


@dataclass(frozen=True)
class HostInfo:
    """Where a snapshot came from."""

    platform: str
    hostname: str
    elevated: bool | None = None


@dataclass
class SignalResult:
    """The records for one signal, and how complete they are."""

    signal: str
    status: str = OK
    issues: list[str] = field(default_factory=list)
    records: list[Any] = field(default_factory=list)

    @property
    def usable(self) -> bool:
        """Whether the records can be compared with another snapshot."""
        return self.status in USABLE

    @classmethod
    def from_dict(cls, signal: str, data: Any) -> SignalResult:
        """Validate the JSON form of one signal."""
        data = _expect_object(data, signal, {"status", "issues", "records"})
        status = data.get("status", OK)
        issues = data.get("issues", [])
        records = data.get("records", [])
        if status not in STATUSES:
            raise FormatError(f"{signal}: status must be one of {', '.join(STATUSES)}")
        if not isinstance(issues, list) or not all(isinstance(i, str) for i in issues):
            raise FormatError(f"{signal}: issues must be a list of strings")
        if not isinstance(records, list):
            raise FormatError(f"{signal}: records must be a list")
        return cls(
            signal,
            status,
            issues,
            [
                parse(RECORD_TYPES[signal], item, f"{signal} record {number}")
                for number, item in enumerate(records, 1)
            ],
        )


@dataclass
class Snapshot:
    """Everything collected from one computer at one moment."""

    host: HostInfo
    created_at: str
    source: str  # "live" or "fixture"
    signals: dict[str, SignalResult]

    def records(self, signal: str) -> list[Any]:
        """Return the records for a signal."""
        return self.signals[signal].records

    def process_map(self) -> dict[int, ProcessRecord]:
        """Return the processes by PID."""
        return {process.pid: process for process in self.records(PROCESSES)}

    def to_dict(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {
            "schema_version": SCHEMA_VERSION,
            "created_at": self.created_at,
            "source": self.source,
            "host": asdict(self.host),
            "signals": {
                name: {
                    "status": result.status,
                    "issues": result.issues,
                    "records": [asdict(record) for record in result.records],
                }
                for name, result in self.signals.items()
            },
        }

    @classmethod
    def from_dict(cls, data: Any) -> Snapshot:
        """Validate the JSON form."""
        if not isinstance(data, dict) or "schema_version" not in data:
            raise FormatError("this is not a keywatch snapshot")
        if data["schema_version"] != SCHEMA_VERSION:
            raise FormatError(
                f"unsupported schema_version {data['schema_version']!r}"
                f" (this version reads {SCHEMA_VERSION})"
            )
        data = _expect_object(
            data, "snapshot", {"schema_version", "created_at", "source", "host", "signals"}
        )
        signals = data.get("signals")
        if not isinstance(signals, dict) or set(signals) != set(SIGNALS):
            raise FormatError(f"signals must contain exactly: {', '.join(SIGNALS)}")
        created_at, source = data.get("created_at"), data.get("source")
        if not isinstance(created_at, str) or not isinstance(source, str):
            raise FormatError("created_at and source must be strings")
        return cls(
            parse_host(data.get("host")),
            created_at,
            source,
            {name: SignalResult.from_dict(name, signals[name]) for name in SIGNALS},
        )


@dataclass(frozen=True)
class Program:
    """Processes that share a name and executable path."""

    name: str
    exe: str | None
    pids: list[int]
    users: list[str]


@dataclass(frozen=True)
class PathChange:
    """A known program name running from a path the baseline did not have."""

    name: str
    old_paths: list[str]
    new_path: str
    pids: list[int]


@dataclass(frozen=True)
class InputChange:
    """Input access by a program that did not have it in the baseline."""

    name: str
    exe: str | None
    pid: int | None
    kind: str
    detail: str


@dataclass(frozen=True)
class PersistenceChange:
    """A persistence entry whose command is different from the baseline."""

    kind: str
    name: str
    location: str
    old_command: str
    command: str


@dataclass(frozen=True)
class ConnectionChange:
    """An external destination this program did not use in the baseline."""

    name: str
    exe: str | None
    pid: int | None
    remote_ip: str
    remote_port: int
    protocol: str
    status: str
    first_external: bool  # the program had no external sockets at all before


@dataclass
class Diff:
    """What a scan has that the baseline does not."""

    compared: list[str] = field(default_factory=list)
    new_processes: list[Program] = field(default_factory=list)
    path_changes: list[PathChange] = field(default_factory=list)
    new_input: list[InputChange] = field(default_factory=list)
    new_persistence: list[PersistenceRecord] = field(default_factory=list)
    changed_persistence: list[PersistenceChange] = field(default_factory=list)
    new_connections: list[ConnectionChange] = field(default_factory=list)
    uncomparable: list[Program] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class RuleHit:
    """One rule that matched, with the evidence in plain language."""

    rule: str
    weight: int
    signals: tuple[str, ...]
    reason: str


@dataclass(frozen=True)
class SuppressedHit:
    """A rule that matched but was excused by an allowlist entry."""

    rule: str
    weight: int
    reason: str
    allowlist_id: str
    justification: str


@dataclass(frozen=True)
class Finding:
    """The scored result for one program."""

    name: str
    exe: str | None
    pids: list[int]
    users: list[str]
    score: int
    risk: str
    confidence: str
    confidence_reason: str
    hits: list[RuleHit]
    suppressed: list[SuppressedHit]
    next_steps: list[str]


def load_json(path: Path) -> Any:
    """Read a JSON file, turning every failure into a KeywatchError."""
    try:
        # "utf-8-sig" also accepts the byte-order mark some Windows editors add.
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except OSError as exc:
        raise KeywatchError(f"cannot read {path}: {exc.strerror or exc}") from exc
    except (ValueError, RecursionError) as exc:
        raise FormatError(f"{path} is not valid JSON") from exc


def parse_host(data: Any) -> HostInfo:
    """Validate the JSON form of a HostInfo."""
    host = parse(HostInfo, data, "host")
    if host.platform not in PLATFORMS:
        raise FormatError(f"host: platform must be one of {', '.join(PLATFORMS)}")
    return host


def parse(cls: type[T], data: Any, where: str) -> T:
    """Build a flat dataclass from JSON, rejecting unknown, missing or mistyped fields."""
    hints = get_type_hints(cls)
    data = _expect_object(data, where, set(hints))
    for spec in fields(cls):  # type: ignore[arg-type]
        if spec.name not in data:
            if spec.default is MISSING:
                raise FormatError(f"{where}: missing field {spec.name!r}")
            continue
        value, hint = data[spec.name], hints[spec.name]
        # bool is a subclass of int, so a plain isinstance would accept pid: true.
        if not isinstance(value, hint) or (
            isinstance(value, bool) and hint in (int, int | None)
        ):
            raise FormatError(f"{where}: wrong type for field {spec.name!r}")
    return cls(**data)


def _expect_object(data: Any, where: str, allowed: set[str]) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise FormatError(f"{where}: expected a JSON object")
    unknown = sorted(set(data) - allowed)
    if unknown:
        raise FormatError(f"{where}: unknown field {unknown[0]!r}")
    return data
