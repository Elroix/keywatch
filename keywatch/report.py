"""Build the report, and render it as JSON or Markdown."""

from __future__ import annotations

import json
import re
import unicodedata
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any

from keywatch import __version__
from keywatch.classify import command_program, is_external
from keywatch.models import (
    INPUT,
    NETWORK,
    OK,
    PERSISTENCE,
    Diff,
    Finding,
    Snapshot,
)
from keywatch.rules import CHANGE, LOCATION, RISK_LEVELS, Allowlist

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_FINDINGS = 2
EXIT_INCOMPLETE = 3

MAX_ROWS = 20

# Repeated in every report, because reports get read without the README.
BLIND_SPOTS = [
    "Kernel-level rootkits can hide processes, files and sockets from keywatch.",
    "Hardware keyloggers, USB sniffers and wireless keystroke capture leave nothing"
    " on this computer for keywatch to see.",
    "Code injected into a trusted program is reported as that trusted program.",
    "This is one moment in time. Something idle or offline during the scan can be missed.",
]


@dataclass
class Report:
    """Everything a scan produced."""

    snapshot: Snapshot
    findings: list[Finding]
    allowlist: Allowlist = field(default_factory=Allowlist)
    diff: Diff | None = None
    baseline: dict[str, str] | None = None  # path, created_at and sha256
    generated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds")
    )

    @property
    def exit_code(self) -> int:
        """Findings outrank gaps, and gaps outrank a clean result."""
        if any(finding.risk in ("medium", "high") for finding in self.findings):
            return EXIT_FINDINGS
        if any(result.status != OK for result in self.snapshot.signals.values()):
            return EXIT_INCOMPLETE
        return EXIT_OK

    def notes(self) -> list[str]:
        """Return the caveats that apply to this particular scan."""
        notes = list(self.allowlist.warnings)
        if self.diff is None:
            notes.append("no baseline was given, so nothing could be checked for changes")
        else:
            notes += self.diff.notes
            if self.diff.uncomparable:
                notes.append(
                    f"{len(self.diff.uncomparable)} programs could not be compared because"
                    " their path was hidden in one of the snapshots"
                )
        processes = self.snapshot.process_map()
        ownerless = sum(
            is_external(item.remote_ip) and item.pid not in processes
            for item in self.snapshot.records(NETWORK)
        )
        if ownerless:
            notes.append(
                f"{ownerless} external connections could not be tied to a program, so"
                " they were not scored"
            )
        return notes


def to_dict(report: Report) -> dict[str, Any]:
    """Build the JSON document."""
    snapshot = report.snapshot
    return {
        "tool": "keywatch",
        "version": __version__,
        "generated_at": report.generated_at,
        "source": snapshot.source,
        "host": asdict(snapshot.host),
        "baseline": report.baseline,
        "summary": {
            "risk_counts": {
                level: sum(finding.risk == level for finding in report.findings)
                for level, _ in RISK_LEVELS
            },
            "allowlisted_programs": sum(bool(f.suppressed) for f in report.findings),
        },
        "coverage": {
            name: {
                "status": result.status,
                "records": len(result.records),
                "issues": result.issues,
            }
            for name, result in snapshot.signals.items()
        },
        "findings": [asdict(finding) for finding in report.findings],
        "diff": _diff_to_dict(report),
        "notes": report.notes(),
        "blind_spots": BLIND_SPOTS,
        "exit_code": report.exit_code,
    }


def _diff_to_dict(report: Report) -> dict[str, Any] | None:
    """Return the diff, marking each item that an allowlist entry excuses."""
    diff = report.diff
    if diff is None:
        return None
    platform = report.snapshot.host.platform

    def mark(item: Any, exe: str | None, signal: str) -> dict[str, Any]:
        entry = report.allowlist.excuse(exe, platform, (signal,))
        return {**asdict(item), "allowlisted_by": entry.id if entry else None}

    def startup(items: list[Any]) -> list[dict[str, Any]]:
        return [
            mark(item, command_program(item.command, platform), PERSISTENCE)
            for item in items
        ]

    return {
        "compared": diff.compared,
        "new_processes": [mark(p, p.exe, CHANGE) for p in diff.new_processes],
        "path_changes": [mark(c, c.new_path, LOCATION) for c in diff.path_changes],
        "new_input": [mark(c, c.exe, INPUT) for c in diff.new_input],
        "new_persistence": startup(diff.new_persistence),
        "changed_persistence": startup(diff.changed_persistence),
        "new_connections": [mark(c, c.exe, NETWORK) for c in diff.new_connections],
        "uncomparable": [asdict(program) for program in diff.uncomparable],
    }


def render_json(report: Report) -> str:
    """Render the report as JSON. ASCII only, so it survives any console."""
    return json.dumps(to_dict(report), indent=2) + "\n"


def render_markdown(report: Report) -> str:
    """Render the report as concise Markdown."""
    data = to_dict(report)
    listed = [finding for finding in report.findings if finding.risk != "info"]
    lines = ["# keywatch report", "", _verdict(report), ""]
    host, baseline = data["host"], data["baseline"]
    lines += [
        f"- Computer: {_safe(host['hostname'])} ({host['platform']},"
        f" {'elevated' if host['elevated'] else 'not elevated'})",
        f"- Data: {'replayed fixture' if data['source'] == 'fixture' else 'live'},"
        f" {_safe(report.snapshot.created_at)}",
    ]
    if baseline:
        lines.append(
            f"- Baseline: {_safe(baseline['path'])}, taken {_safe(baseline['created_at'])},"
            f" SHA-256 `{baseline['sha256']}`"
        )
    else:
        lines.append("- Baseline: none")
    lines += ["", "## Findings", ""]
    if listed:
        lines += ["| Risk | Score | Confidence | Program |", "| --- | --- | --- | --- |"]
        lines += [
            f"| {f.risk.upper()} | {f.score} | {f.confidence} | {_safe(f.name)} |"
            for f in listed
        ]
        for finding in listed:
            lines += ["", *_finding_section(finding)]
    else:
        lines.append("Nothing scored 20 or more.")
    info = len(report.findings) - len(listed)
    if info:
        lines += ["", f"{info} more scored under 20. They are only in the JSON report."]

    lines += _allowlist_section(report.findings)
    if data["diff"] is not None:
        lines += ["", "## Changes since the baseline", "", *_diff_section(data["diff"])]

    lines += ["", "## Coverage", "", "| Signal | Status | Records | Notes |"]
    lines += ["| --- | --- | --- | --- |"]
    lines += [
        f"| {name} | {item['status']} | {item['records']} |"
        f" {_safe('; '.join(item['issues'])) or '-'} |"
        for name, item in data["coverage"].items()
    ]
    if data["notes"]:
        lines += ["", *(f"- {_safe(note)}" for note in data["notes"])]
    lines += ["", "## What keywatch cannot see", "", *(f"- {b}" for b in BLIND_SPOTS)]
    return "\n".join(lines) + "\n"


def _verdict(report: Report) -> str:
    if report.exit_code == EXIT_FINDINGS:
        worst = report.findings[0]
        return (
            f"**Review needed.** Highest: {_safe(worst.name)}, {worst.risk} risk,"
            f" {worst.score}/100. A score is a reason to look, not proof."
        )
    if report.exit_code == EXIT_INCOMPLETE:
        return (
            "**Incomplete.** Nothing reached medium risk, but some data could not be"
            " collected. See Coverage."
        )
    return (
        "**Nothing reached medium risk.** This does not prove the computer is clean."
        " See what keywatch cannot see."
    )


def _finding_section(finding: Finding) -> list[str]:
    lines = [
        f"### {_safe(finding.name)}: {finding.risk} risk, {finding.score}/100",
        "",
        f"- Path: {_safe(finding.exe or 'hidden or unknown')}",
        f"- PIDs: {', '.join(map(str, finding.pids[:10])) or 'not running'}"
        + (f" and {len(finding.pids) - 10} more" if len(finding.pids) > 10 else ""),
        f"- Confidence: {finding.confidence} ({finding.confidence_reason})",
        "",
        "Why:",
        "",
        *(f"- `{hit.weight:+d}` {_safe(hit.reason)}" for hit in finding.hits),
        "",
        "Next steps:",
        "",
        *(f"{number}. {step}" for number, step in enumerate(finding.next_steps, 1)),
    ]
    return lines


def _allowlist_section(findings: list[Finding]) -> list[str]:
    excused = [finding for finding in findings if finding.suppressed]
    if not excused:
        return []
    lines = [
        "",
        "## Excused by the allowlist",
        "",
        "| Program | Points removed | Entry | Justification |",
        "| --- | --- | --- | --- |",
    ]
    for finding in excused:
        entries: dict[tuple[str, str], int] = defaultdict(int)
        for hit in finding.suppressed:
            entries[hit.allowlist_id, hit.justification] += hit.weight
        lines += [
            f"| {_safe(finding.name)} | {points} | {_safe(entry_id)} | {_safe(why)} |"
            for (entry_id, why), points in entries.items()
        ]
    return lines


def _diff_section(diff: dict[str, Any]) -> list[str]:
    rows: list[str] = []
    for item in diff["new_processes"]:
        rows.append(_row("New program", item, item["exe"] or "path hidden"))
    for item in diff["path_changes"]:
        old = ", ".join(item["old_paths"])
        rows.append(_row("Path change", item, f"{item['new_path']} (was {old})"))
    for item in diff["new_input"]:
        rows.append(_row("New input access", item, f"{item['kind']}: {item['detail']}"))
    for item in diff["new_persistence"]:
        rows.append(_row("New startup entry", item, f"{item['command']} ({item['location']})"))
    for item in diff["changed_persistence"]:
        rows.append(
            _row("Changed startup entry", item, f"{item['command']} (was {item['old_command']})")
        )
    # A browser alone can have dozens of new destinations, so use a line per program.
    by_program: dict[tuple[str, str | None], list[dict[str, Any]]] = defaultdict(list)
    for item in diff["new_connections"]:
        by_program[item["name"], item["exe"]].append(item)
    for items in by_program.values():
        shown = ", ".join(f"{i['remote_ip']} port {i['remote_port']}" for i in items[:3])
        more = f" and {len(items) - 3} more" if len(items) > 3 else ""
        rows.append(_row("New external connection", items[0], shown + more))
    if not rows:
        return ["No changes in the signals that could be compared."]
    lines = [
        "| Change | Name | Detail | Allowlisted |",
        "| --- | --- | --- | --- |",
        *rows[:MAX_ROWS],
    ]
    if len(rows) > MAX_ROWS:
        lines += ["", f"{len(rows) - MAX_ROWS} more changes are in the JSON report."]
    return lines


def _row(change: str, item: dict[str, Any], detail: str) -> str:
    excuse = item["allowlisted_by"]
    return f"| {change} | {_safe(item['name'])} | {_safe(detail)} | {_safe(excuse or 'no')} |"


# Characters escaped only where Markdown would act on them, so that Windows paths
# stay readable in a terminal: a backslash before punctuation, an underscore at the
# edge of a word, and the start of a web address (which would become a link).
_SPECIAL = re.compile(
    r"[`*\[<>|~&]|\\(?=[!-/:-@\[-`{-~]|$)|(?<![^\W_])_|_(?![^\W_])|:(?=//)|(?<=www)\.",
    re.IGNORECASE,
)


def _safe(text: str) -> str:
    """Make untrusted text harmless in Markdown and on a terminal.

    Process names and paths are chosen by whoever wrote the program. Without this
    they could add table cells, links or HTML, or use control characters to hide.
    """
    visible = "".join(
        char.encode("unicode_escape").decode("ascii")
        if unicodedata.category(char).startswith(("C", "Zl", "Zp"))
        else char
        for char in text
    )
    return _SPECIAL.sub(r"\\\g<0>", visible)
