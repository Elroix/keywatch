"""Weighted scoring rules and the allowlist.

Every rule adds a fixed, documented number of points and states its evidence.
There is no hidden model: a score is the sum of the listed rules, kept within
0 to 100.
"""

from __future__ import annotations

import ntpath
import posixpath
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any

from keywatch.baseline import UNKNOWN_PROGRAM, group_programs
from keywatch.classify import (
    base_name,
    command_program,
    imitates_system_program,
    is_external,
    is_script_host,
    location_of,
    normalize_name,
    normalize_path,
    program_key,
)
from keywatch.models import (
    INPUT,
    INPUT_KINDS,
    NETWORK,
    OK,
    PERSISTENCE,
    PROCESSES,
    ConnectionChange,
    ConnectionRecord,
    Diff,
    Finding,
    FormatError,
    InputChange,
    InputIndicator,
    PathChange,
    PersistenceChange,
    PersistenceRecord,
    RuleHit,
    Snapshot,
    SuppressedHit,
    load_json,
)

# The kinds of evidence a rule can draw on. The first four can be allowlisted.
# Where a program runs from cannot: a trusted name in a strange place is exactly
# what an impostor looks like.
CHANGE = "change"
LOCATION = "location"
ALLOWABLE = (INPUT, NETWORK, PERSISTENCE, CHANGE)

RISK_LEVELS = (("high", 65), ("medium", 40), ("low", 20), ("info", 0))
CONFIDENCE_LEVELS = ("low", "medium", "high")
MIN_JUSTIFICATION = 15


@dataclass
class Subject:
    """One program and everything observed about it."""

    name: str
    exe: str | None
    platform: str
    pids: list[int] = field(default_factory=list)
    users: list[str] = field(default_factory=list)
    inputs: list[InputIndicator] = field(default_factory=list)
    connections: list[ConnectionRecord] = field(default_factory=list)  # external only
    persistence: list[PersistenceRecord] = field(default_factory=list)
    is_new: bool = False
    path_change: PathChange | None = None
    new_input: list[InputChange] = field(default_factory=list)
    new_persistence: list[PersistenceRecord] = field(default_factory=list)
    changed_persistence: list[PersistenceChange] = field(default_factory=list)
    new_connections: list[ConnectionChange] = field(default_factory=list)
    baseline_verified: bool = False  # every signal it shows was compared

    def location(self, kind: str) -> str | None:
        """Return the path or command that is in a `kind` location, if any."""
        candidates = [self.exe or "", *(entry.command for entry in self.persistence)]
        for text in candidates:
            if location_of(text, self.platform) == kind:
                return text
        return None

    def unchanged(self) -> bool:
        """Whether the baseline had all of this, ignoring new destinations."""
        return self.baseline_verified and not (
            self.is_new
            or self.path_change
            or self.new_input
            or self.new_persistence
            or self.changed_persistence
            or any(change.first_external for change in self.new_connections)
        )


@dataclass(frozen=True)
class Rule:
    """A scoring rule. `check` returns the evidence, or None if it does not match."""

    id: str
    weight: int
    signals: tuple[str, ...]
    check: Callable[[Subject], str | None]


RULES: list[Rule] = []


def _rule(
    rule_id: str, weight: int, *signals: str
) -> Callable[[Callable[[Subject], str | None]], Callable[[Subject], str | None]]:
    def register(check: Callable[[Subject], str | None]) -> Callable[[Subject], str | None]:
        RULES.append(Rule(rule_id, weight, signals, check))
        return check

    return register


@_rule("input-access", 25, INPUT)
def _input_access(s: Subject) -> str | None:
    """Can read keyboard input."""
    if not s.inputs:
        return None
    kinds = dict.fromkeys(
        f"{INPUT_KINDS.get(i.kind, 'has input access: ' + i.kind)} ({i.detail})"
        for i in s.inputs
    )
    return _listed(list(kinds))


@_rule("new-input-access", 15, INPUT)
def _new_input_access(s: Subject) -> str | None:
    """Did not have that input access in the baseline."""
    return "this input access is not in the baseline" if s.new_input else None


@_rule("volatile-path", 20, LOCATION)
def _volatile_path(s: Subject) -> str | None:
    """Runs from a temporary, download or shared folder."""
    where = s.location("volatile")
    return f"runs from a temporary or shared folder: {where}" if where else None


@_rule("user-writable-path", 5, LOCATION)
def _user_writable_path(s: Subject) -> str | None:
    """Runs from a folder a normal user can write to (common for real software)."""
    where = None if s.location("volatile") else s.location("user-writable")
    return f"runs from a folder a normal user can change: {where}" if where else None


@_rule("system-name-imitation", 30, LOCATION)
def _system_name_imitation(s: Subject) -> str | None:
    """Uses the name of a Windows system program outside its real folder."""
    if imitates_system_program(s.name, s.exe, s.platform):
        return f"is named like the Windows program {s.name} but runs from {s.exe}"
    return None


@_rule("path-change", 20, LOCATION)
def _path_change(s: Subject) -> str | None:
    """Has a name from the baseline but a different path."""
    if s.path_change is None:
        return None
    return f"the baseline has {s.name} at {_listed(s.path_change.old_paths)}, not here"


@_rule("new-program", 5, CHANGE)
def _new_program(s: Subject) -> str | None:
    """Was not running in the baseline."""
    return "was not running when the baseline was taken" if s.is_new else None


@_rule("external-connection", 10, NETWORK)
def _external_connection(s: Subject) -> str | None:
    """Has a connection to an internet address."""
    if not s.connections:
        return None
    where = dict.fromkeys(
        f"{_endpoint(c.remote_ip, c.remote_port)} ({c.status})" for c in s.connections
    )
    return f"is connected to {_listed(list(where))}"


@_rule("first-external-connection", 10, NETWORK)
def _first_external(s: Subject) -> str | None:
    """Had no internet connections in the baseline."""
    if any(change.first_external for change in s.new_connections):
        return "had no internet connections in the baseline"
    return None


@_rule("persistence", 10, PERSISTENCE)
def _persistence(s: Subject) -> str | None:
    """Starts on its own."""
    if not s.persistence:
        return None
    return "starts on its own through " + _listed(
        [f"{entry.name} ({entry.location})" for entry in s.persistence]
    )


@_rule("new-persistence", 15, PERSISTENCE)
def _new_persistence(s: Subject) -> str | None:
    """Has a startup entry that is not in the baseline."""
    if not s.new_persistence:
        return None
    names = _listed([entry.name for entry in s.new_persistence])
    return f"startup entry not in the baseline: {names}"


@_rule("changed-persistence", 15, PERSISTENCE)
def _changed_persistence(s: Subject) -> str | None:
    """Has a startup entry whose command changed since the baseline."""
    if not s.changed_persistence:
        return None
    return "startup command changed since the baseline: " + _listed(
        [f"{c.name} was {c.old_command!r}" for c in s.changed_persistence]
    )


@_rule("volatile-path+external-connection", 15, LOCATION, NETWORK)
def _volatile_and_external(s: Subject) -> str | None:
    """Combination: runs from a volatile folder and talks to the internet."""
    if s.connections and s.location("volatile"):
        return "combination: a program in a temporary or shared folder is online"
    return None


@_rule("input-access+persistence", 20, INPUT, PERSISTENCE)
def _input_and_persistence(s: Subject) -> str | None:
    """Combination: can read input and starts on its own."""
    if s.inputs and s.persistence:
        return "combination: can read input and would survive a restart"
    return None


@_rule("input-access+external-connection", 20, INPUT, NETWORK)
def _input_and_external(s: Subject) -> str | None:
    """Combination: can read input and send data out."""
    if s.inputs and s.connections:
        return "combination: can read input and send data to the internet"
    return None


@_rule("unchanged-since-baseline", -30, CHANGE)
def _unchanged(s: Subject) -> str | None:
    """Looks the same as in the baseline, so this is a deduction."""
    return "nothing about this program changed since the baseline" if s.unchanged() else None


@dataclass(frozen=True)
class AllowlistEntry:
    """A documented exception for one program."""

    id: str
    program: str
    path: str
    allow: tuple[str, ...]
    justification: str
    expires: date | None = None

    def matches(self, exe: str | None, platform: str) -> bool:
        """Whether this covers a path. A program with a hidden path never matches."""
        if not exe or _is_windows_path(self.path) != (platform == "windows"):
            return False
        pattern = re.escape(normalize_path(self.path, platform))
        pattern = pattern.replace(r"\*", r"[^\\/]*")  # "*" stays within one folder name
        return re.fullmatch(pattern, normalize_path(exe, platform)) is not None


@dataclass
class Allowlist:
    """The active allowlist entries, and warnings about questionable ones."""

    entries: list[AllowlistEntry] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def excuse(
        self, exe: str | None, platform: str, signals: tuple[str, ...]
    ) -> AllowlistEntry | None:
        """Return the entry that excuses evidence of any of these kinds."""
        for entry in self.entries:
            if set(signals) & set(entry.allow) and entry.matches(exe, platform):
                return entry
        return None


def load_allowlist(path: Path, today: date | None = None) -> Allowlist:
    """Read and validate an allowlist file."""
    data = load_json(path)
    entries = data.get("entries") if isinstance(data, dict) else None
    if not isinstance(entries, list) or data.get("version") != 1 or len(data) != 2:
        raise FormatError(f'{path}: expected {{"version": 1, "entries": [...]}}')
    allowlist = Allowlist()
    seen: set[str] = set()
    for number, item in enumerate(entries, 1):
        try:
            entry = _parse_entry(item)
        except ValueError as exc:
            raise FormatError(f"{path}: entry {number}: {exc}") from exc
        if entry.id in seen:
            raise FormatError(f"{path}: entry {number}: duplicate id {entry.id!r}")
        seen.add(entry.id)
        if entry.expires and entry.expires < (today or date.today()):
            allowlist.warnings.append(
                f"allowlist entry {entry.id!r} expired on {entry.expires} and was ignored"
            )
            continue
        if is_script_host(entry.path, "windows" if _is_windows_path(entry.path) else "linux"):
            allowlist.warnings.append(
                f"allowlist entry {entry.id!r} covers a script host, so it also excuses"
                " any script that program runs"
            )
        allowlist.entries.append(entry)
    return allowlist


def _parse_entry(item: Any) -> AllowlistEntry:
    if not isinstance(item, dict):
        raise ValueError("expected a JSON object")
    required = ("id", "program", "path", "justification")
    unknown = sorted(set(item) - {*required, "allow", "expires"})
    if unknown:
        raise ValueError(f"unknown field {unknown[0]!r}")
    for name in required:
        if not isinstance(item.get(name), str) or not item[name].strip():
            raise ValueError(f"{name!r} is required")
    if len(item["justification"].strip()) < MIN_JUSTIFICATION:
        raise ValueError(
            f"'justification' must explain the exception (at least {MIN_JUSTIFICATION}"
            " characters)"
        )
    allow = item.get("allow")
    if not isinstance(allow, list) or not allow or any(a not in ALLOWABLE for a in allow):
        raise ValueError(f"'allow' must list one or more of: {', '.join(ALLOWABLE)}")
    path = item["path"]
    if not (_is_windows_path(path) or path.startswith("/")):
        raise ValueError("'path' must be a full path, because names are easy to imitate")
    if "**" in path or "*" in ntpath.basename(posixpath.basename(path)):
        raise ValueError("'path' may use * only for part of a folder name")
    expires = item.get("expires")
    if expires is not None:
        try:
            expires = date.fromisoformat(expires)
        except (TypeError, ValueError):
            raise ValueError("'expires' must be a date such as 2027-06-30") from None
    return AllowlistEntry(
        item["id"], item["program"], path, tuple(allow), item["justification"], expires
    )


def _is_windows_path(path: str) -> bool:
    return re.match(r"[A-Za-z]:[\\/]|\\\\", path) is not None


def build_subjects(snapshot: Snapshot, diff: Diff | None) -> list[Subject]:
    """Gather the evidence from every signal under the program it belongs to."""
    platform = snapshot.host.platform
    subjects: dict[str, Subject] = {}
    by_name: dict[str, str] = {}
    by_pid: dict[int, Subject] = {}

    for program in group_programs(snapshot.records(PROCESSES), platform):
        key = program_key(program.name, program.exe, platform)
        subject = subjects.setdefault(key, Subject(program.name, program.exe, platform))
        subject.pids += program.pids
        subject.users += [user for user in program.users if user not in subject.users]
        by_name.setdefault(normalize_name(program.name, platform), key)
        by_pid.update(dict.fromkeys(program.pids, subject))

    def by_program(name: str, exe: str | None) -> Subject:
        key = program_key(name, exe, platform)
        return subjects.setdefault(key, Subject(name, exe, platform))

    def by_command(entry: PersistenceRecord | PersistenceChange) -> Subject:
        program = command_program(entry.command, platform)
        name = base_name(program, platform) or entry.name
        if name != program:  # It has a folder, so the path identifies it.
            return by_program(name, program or None)
        key = by_name.get(normalize_name(name, platform))
        return subjects[key] if key else by_program(name, None)

    for indicator in snapshot.records(INPUT):
        subject = by_pid.get(indicator.pid) or by_program(UNKNOWN_PROGRAM, None)
        subject.inputs.append(indicator)
    for entry in snapshot.records(PERSISTENCE):
        by_command(entry).persistence.append(entry)
    for connection in snapshot.records(NETWORK):
        # Without an owner there is no program to judge. The report counts these.
        if connection.pid in by_pid and is_external(connection.remote_ip):
            by_pid[connection.pid].connections.append(connection)

    if diff is not None:
        _apply_diff(diff, by_program, by_command)
        unknown = {program_key(p.name, p.exe, platform) for p in diff.uncomparable}
        for key, subject in subjects.items():
            shown = {
                PROCESSES: subject.pids,
                INPUT: subject.inputs,
                PERSISTENCE: subject.persistence,
                NETWORK: subject.connections,
            }
            subject.baseline_verified = key not in unknown and all(
                signal in diff.compared for signal, evidence in shown.items() if evidence
            )
    return list(subjects.values())


def _apply_diff(
    diff: Diff,
    by_program: Callable[[str, str | None], Subject],
    by_command: Callable[[PersistenceRecord | PersistenceChange], Subject],
) -> None:
    for program in diff.new_processes:
        by_program(program.name, program.exe).is_new = True
    for moved in diff.path_changes:
        by_program(moved.name, moved.new_path).path_change = moved
    for access in diff.new_input:
        by_program(access.name, access.exe).new_input.append(access)
    for entry in diff.new_persistence:
        by_command(entry).new_persistence.append(entry)
    for changed in diff.changed_persistence:
        by_command(changed).changed_persistence.append(changed)
    for connection in diff.new_connections:
        if connection.name != UNKNOWN_PROGRAM:
            by_program(connection.name, connection.exe).new_connections.append(connection)


def evaluate(
    snapshot: Snapshot, diff: Diff | None = None, allowlist: Allowlist | None = None
) -> list[Finding]:
    """Score every program, highest first. Programs that match no rule are left out."""
    allowlist = allowlist or Allowlist()
    input_checked = snapshot.signals[INPUT].status == OK
    findings = []
    for subject in build_subjects(snapshot, diff):
        hits: list[RuleHit] = []
        suppressed: list[SuppressedHit] = []
        for rule in RULES:
            reason = rule.check(subject)
            if reason is None:
                continue
            entry = (
                allowlist.excuse(subject.exe, subject.platform, rule.signals)
                if rule.weight > 0
                else None
            )
            if entry:
                suppressed.append(
                    SuppressedHit(
                        rule.id, rule.weight, reason, entry.id, entry.justification
                    )
                )
            else:
                hits.append(RuleHit(rule.id, rule.weight, rule.signals, reason))
        if not suppressed and not any(hit.weight > 0 for hit in hits):
            continue
        score = max(0, min(100, sum(hit.weight for hit in hits)))
        risk = next(level for level, minimum in RISK_LEVELS if score >= minimum)
        confidence, reason = _confidence(hits, diff is not None, input_checked)
        findings.append(
            Finding(
                name=subject.name,
                exe=subject.exe,
                pids=subject.pids,
                users=subject.users,
                score=score,
                risk=risk,
                confidence=confidence,
                confidence_reason=reason,
                hits=hits,
                suppressed=suppressed,
                next_steps=_next_steps(subject, hits, risk),
            )
        )
    return sorted(findings, key=lambda f: (-f.score, f.name.lower(), f.exe or ""))


def _confidence(
    hits: list[RuleHit], has_baseline: bool, input_checked: bool
) -> tuple[str, str]:
    """Rate how well supported a score is, separately from how bad it would be."""
    kinds = {signal for hit in hits if hit.weight > 0 for signal in hit.signals}
    level = min(max(len(kinds), 1), 3) - 1
    noun = "kind" if len(kinds) == 1 else "kinds"
    reasons = [f"{len(kinds)} independent {noun} of evidence"]
    if not has_baseline:
        level -= 1
        reasons.append("no baseline to compare with")
    if INPUT not in kinds and not input_checked:
        level -= 1
        reasons.append("keyboard access could not be fully checked")
    return CONFIDENCE_LEVELS[max(level, 0)], "; ".join(reasons)


def _next_steps(subject: Subject, hits: list[RuleHit], risk: str) -> list[str]:
    if risk == "info":
        return []
    kinds = {signal for hit in hits if hit.weight > 0 for signal in hit.signals}
    steps = []
    if risk == "high":
        steps.append(
            "Until this is explained, do not type passwords on this computer. Change"
            " important ones from a different, trusted device."
        )
    steps.append(
        "Identify the program: check its digital signature or package owner, its"
        " install date, and whether anyone remembers installing it."
    )
    if INPUT in kinds:
        steps.append("Ask whether it has a reason to read the keyboard outside its own window.")
    if NETWORK in kinds:
        steps.append("Look up the remote addresses and compare them with the vendor's.")
    if PERSISTENCE in kinds:
        steps.append("Review its startup entry. Record it before disabling anything.")
    if risk == "high":
        steps.append(
            "Keep the file and this report as evidence, scan with up-to-date antivirus,"
            " and tell your IT or security team if you have one."
        )
    steps.append(
        "If it is legitimate, add an allowlist entry with a justification instead of"
        " replacing the baseline."
    )
    return steps


def _endpoint(ip: str, port: int) -> str:
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


def _listed(items: list[str], limit: int = 3) -> str:
    """Join a few items, saying how many were left out."""
    text = ", ".join(items[:limit])
    return f"{text} and {len(items) - limit} more" if len(items) > limit else text
