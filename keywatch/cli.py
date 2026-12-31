"""Command-line entry point for keywatch."""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import NoReturn

from keywatch import __version__
from keywatch.baseline import (
    diff_snapshots,
    file_sha256,
    load_baseline,
    save_baseline,
    write_text,
)
from keywatch.collectors import take_snapshot
from keywatch.models import OK, KeywatchError
from keywatch.report import EXIT_ERROR, EXIT_OK, Report, render_json, render_markdown
from keywatch.rules import Allowlist, evaluate, load_allowlist

DEFAULT_BASELINE = Path("keywatch-baseline.json")


class _Parser(argparse.ArgumentParser):
    """Parser that exits 1 on usage errors, because keywatch uses 2 for findings."""

    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        self.exit(EXIT_ERROR, f"{self.prog}: error: {message}\n")


def build_parser() -> argparse.ArgumentParser:
    """Create the argument parser."""
    parser = _Parser(
        prog="keywatch",
        description="Look for signs of a keylogger by comparing this computer with a"
        " known-good baseline. Read-only: nothing is blocked, changed or removed.",
        epilog="Exit codes: 0 nothing at medium risk or above, 1 error, 2 findings to"
        " review, 3 nothing found but some data could not be collected.",
        allow_abbrev=False,
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    baseline = commands.add_parser(
        "baseline", help="save a snapshot of a clean computer", allow_abbrev=False
    )
    baseline.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_BASELINE,
        metavar="FILE",
        help="where to save it (default: %(default)s)",
    )
    baseline.add_argument(
        "--force", action="store_true", help="replace an existing baseline"
    )
    baseline.set_defaults(run=_run_baseline)

    scan = commands.add_parser(
        "scan", help="scan, score and report", allow_abbrev=False
    )
    scan.add_argument(
        "--baseline", type=Path, metavar="FILE", help="compare with this baseline"
    )
    scan.add_argument(
        "--allowlist", type=Path, metavar="FILE", help="apply these documented exceptions"
    )
    style = scan.add_mutually_exclusive_group()
    style.add_argument("--json", action="store_true", help="write the full report as JSON")
    style.add_argument(
        "--markdown", action="store_true", help="write a concise report (the default)"
    )
    scan.add_argument(
        "--output", type=Path, metavar="FILE", help="write the report here, not to stdout"
    )
    scan.set_defaults(run=_run_scan)

    for command in (baseline, scan):
        command.add_argument(
            "--fixture-dir",
            type=Path,
            metavar="DIR",
            help="dry run: replay JSON files instead of reading this computer",
        )
    return parser


def _run_baseline(args: argparse.Namespace) -> int:
    snapshot = take_snapshot(args.fixture_dir)
    save_baseline(snapshot, args.output, args.force)
    print(f"Saved {args.output} (SHA-256 {file_sha256(args.output)})")
    for name, result in snapshot.signals.items():
        gaps = "" if result.status == OK else f" - {'; '.join(result.issues)}"
        print(f"  {name}: {len(result.records)} records, {result.status}{gaps}")
    risky = [f.name for f in evaluate(snapshot) if f.risk in ("medium", "high")]
    if risky:
        print(
            f"Warning: already suspicious: {', '.join(map(repr, risky[:5]))}. Run"
            " 'keywatch scan' and explain these before trusting this baseline.",
            file=sys.stderr,
        )
    print("A baseline is only as good as the computer was when it was taken.")
    return EXIT_OK


def _run_scan(args: argparse.Namespace) -> int:
    # Load the files first, so a mistake in one is reported before a slow scan.
    baseline = load_baseline(args.baseline) if args.baseline else None
    allowlist = load_allowlist(args.allowlist) if args.allowlist else Allowlist()
    snapshot = take_snapshot(args.fixture_dir)
    diff = diff_snapshots(baseline, snapshot) if baseline else None
    report = Report(snapshot, evaluate(snapshot, diff, allowlist), allowlist, diff)
    if baseline:
        report.baseline = {
            "path": str(args.baseline),
            "created_at": baseline.created_at,
            "sha256": file_sha256(args.baseline),
        }
    text = render_json(report) if args.json else render_markdown(report)
    if args.output:
        write_text(args.output, text)
        print(f"Saved {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(text)
    sys.stdout.flush()
    return report.exit_code


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return its exit code."""
    for stream in (sys.stdout, sys.stderr):
        # Names can hold characters the console's encoding lacks.
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    args = build_parser().parse_args(argv)
    try:
        return args.run(args)
    except KeywatchError as exc:
        print(f"keywatch: {exc}", file=sys.stderr)
    except KeyboardInterrupt:
        print("\nkeywatch: cancelled.", file=sys.stderr)
    except OSError:
        # The program reading our output went away. Redirect stdout so that the
        # flush at exit cannot fail as well.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
    return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
