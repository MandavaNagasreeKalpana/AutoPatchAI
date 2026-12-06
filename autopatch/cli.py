"""Command-line interface.

``autopatch scan`` exit codes:
  0  scan completed (with or without findings)
  1  scan completed with supported findings and --fail-on-findings was given
  2  operational error: bad arguments, missing project directory, Bandit
     missing or crashing, malformed results, or the report could not be written

``autopatch patch`` exit codes:
  0  every selected finding produced a candidate (or, with --dry-run, a
     context and prompt)
  1  at least one finding failed or was skipped (see the report)
  2  operational error: missing Groq configuration, scan failure or errors,
     or the report could not be written

``patch`` never modifies the project: candidates are UNVERIFIED and only
written, redacted, to the JSON report.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from collections.abc import Sequence
from pathlib import Path

from autopatch.config import ConfigError, MissingLLMConfigError, load_settings
from autopatch.models import ScanResult
from autopatch.patch_generator import PatchGeneratorAgent, generate_for_scan
from autopatch.scanner import ScannerAgent, ScannerError
from autopatch.scanner.errors import escape_for_terminal, safe_error_message

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2
MAX_LISTED_FINDINGS = 50


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="autopatch",
        description="AutoPatch AI: AST-aware security vulnerability remediation for Python.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser(
        "scan",
        help="Scan a Python project for supported vulnerabilities (read-only).",
        description="Scan a Python project with Bandit + AST. Never modifies or runs the project.",
    )
    scan.add_argument("project_dir", help="Directory to scan.")
    scan.add_argument("-o", "--output", help="Write the full scan result as JSON to this file.")
    scan.add_argument(
        "-e",
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="Glob for paths or directory names to skip (repeatable), e.g. 'tests' or 'legacy/*'.",
    )
    scan.add_argument(
        "--ignore-nosec",
        action="store_true",
        help="Report issues even on lines marked '# nosec'.",
    )
    scan.add_argument(
        "--fail-on-findings",
        action="store_true",
        help="Exit with code 1 when supported findings are present.",
    )

    patch = sub.add_parser(
        "patch",
        help="Scan a project and generate UNVERIFIED candidate patches with Groq.",
        description=(
            "Scan a project, then ask the Patch Generator Agent for one candidate patch per "
            "supported finding. Never modifies the project: candidates (redacted) are only "
            "written to the JSON report. Requires GROQ_API_KEY and GROQ_MODEL unless --dry-run."
        ),
    )
    patch.add_argument("project_dir", help="Directory to scan and patch (read-only).")
    patch.add_argument("-o", "--output", help="Write the candidate report as JSON to this file.")
    patch.add_argument(
        "-e", "--exclude", action="append", default=[], metavar="GLOB",
        help="Glob for paths or directory names to skip (repeatable).",
    )  # fmt: skip
    patch.add_argument("--ignore-nosec", action="store_true", help="Report issues even on '# nosec' lines.")
    patch.add_argument(
        "--dry-run", action="store_true",
        help="Build every context and prompt (all safety checks) without calling the LLM.",
    )  # fmt: skip
    patch.add_argument(
        "--finding", action="append", default=None, metavar="FINDING_ID",
        help="Only patch this finding ID (repeatable).",
    )  # fmt: skip
    patch.add_argument("--limit", type=_positive_int, metavar="N", help="Patch at most N findings.")
    return parser


def _positive_int(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return number


def _err(message: str) -> None:
    print(f"ERROR: {escape_for_terminal(message)}", file=sys.stderr)


def _show(text: object) -> str:
    """Paths, reasons and messages can come from file names or Bandit
    metadata: control characters are printed as visible escapes."""
    return escape_for_terminal(str(text))


def _check_output_path(output: Path, result: ScanResult) -> str | None:
    if output.suffix.lower() != ".json":
        return "output file must have a .json extension"
    root = Path(result.project_root)
    try:
        resolved = output.resolve()
    except OSError as exc:
        return f"invalid output path: {safe_error_message(exc)}"
    if resolved.is_relative_to(root):
        rel = resolved.relative_to(root).as_posix()
        if rel in set(result.files_scanned):
            return "output file would overwrite a scanned source file"
    if resolved.is_dir():
        return "output path is a directory"
    return None


def _print_summary(result: ScanResult) -> None:
    print(f"AutoPatch scan: {_show(result.project_root)}")
    print(
        f"Bandit {_show(result.scanner_version)} | files scanned: {len(result.files_scanned)} | "
        f"skipped: {len(result.skipped_files)} | {result.duration_seconds:.2f}s"
    )
    print(f"Supported findings: {len(result.findings)}")
    for category, count in result.counts_by_category().items():
        print(f"  {category.value:<26}{count}")
    for finding in result.findings[:MAX_LISTED_FINDINGS]:
        print(
            f"  - {_show(finding.file_path)}:{finding.line}  {_show(finding.rule_id)}  "
            f"{finding.severity.value:<8} {finding.category.value}"
        )
    if len(result.findings) > MAX_LISTED_FINDINGS:
        print(f"  ... {len(result.findings) - MAX_LISTED_FINDINGS} more (see JSON output)")

    related = Counter(f.rule_id for f in result.related_findings)
    ignored = Counter(i.rule_id for i in result.ignored_issues)
    print(
        f"Related (informational, not patched): {len(result.related_findings)}"
        + (f"  [{', '.join(f'{k} x{v}' for k, v in sorted(related.items()))}]" if related else "")
    )
    print(
        f"Ignored (unsupported Bandit rules): {len(result.ignored_issues)}"
        + (f"  [{', '.join(f'{k} x{v}' for k, v in sorted(ignored.items()))}]" if ignored else "")
    )
    for skipped in result.skipped_files:
        print(f"  skipped: {_show(skipped.file_path)} ({_show(skipped.reason)})")
    for error in result.errors:
        _err(error)


def _cmd_scan(args: argparse.Namespace) -> int:
    agent = ScannerAgent(exclude=args.exclude, ignore_nosec=args.ignore_nosec)
    try:
        result = agent.scan(args.project_dir)
    except ScannerError as exc:
        _err(f"scan failed: {exc}")
        return EXIT_ERROR

    _print_summary(result)

    if args.output:
        output = Path(args.output)
        problem = _check_output_path(output, result)
        if problem:
            _err(problem)
            return EXIT_ERROR
        try:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(result.model_dump_json(indent=2) + "\n", encoding="utf-8")
        except OSError as exc:
            _err(f"could not write report: {safe_error_message(exc)}")
            return EXIT_ERROR
        print(f"Report written to {_show(output)}")

    if not result.ok:
        print("Result: scan finished with errors (see above); results may be incomplete.")
        return EXIT_ERROR
    if result.findings:
        print(f"Result: {len(result.findings)} supported finding(s).")
        return EXIT_FINDINGS if args.fail_on_findings else EXIT_OK
    print("Result: no supported vulnerabilities found. The scan completed successfully.")
    return EXIT_OK


def _cmd_patch(args: argparse.Namespace) -> int:
    agent = None
    if not args.dry_run:
        try:  # fail before scanning if Groq is not configured
            agent = PatchGeneratorAgent.from_settings(load_settings())
        except MissingLLMConfigError as exc:
            _err(f"{exc} Use --dry-run to check the patch contexts without the LLM.")
            return EXIT_ERROR
        except ConfigError as exc:
            _err(f"invalid configuration: {exc}")
            return EXIT_ERROR

    try:
        result = ScannerAgent(exclude=args.exclude, ignore_nosec=args.ignore_nosec).scan(args.project_dir)
    except ScannerError as exc:
        _err(f"scan failed: {exc}")
        return EXIT_ERROR
    for error in result.errors:
        _err(error)
    print(f"AutoPatch patch: {_show(result.project_root)}")
    print(f"Supported findings: {len(result.findings)}" + ("  (dry run: no LLM calls)" if args.dry_run else ""))

    batch = generate_for_scan(result, agent, dry_run=args.dry_run, finding_ids=args.finding, limit=args.limit)
    for outcome in batch.outcomes:
        detail = f" - {outcome.error_type}: {outcome.error}" if outcome.error_type else ""
        print(
            f"  [{outcome.status:<9}] {_show(outcome.file_path)}:{outcome.line}  "
            f"{_show(outcome.rule_id)}{_show(detail)}"
        )
    counts = batch.counts
    print(
        f"Candidates: {counts['generated']} generated, {counts['ready']} ready (dry run), "
        f"{counts['failed']} failed, {counts['skipped']} skipped. All candidates are UNVERIFIED."
    )

    if args.output:
        output = Path(args.output)
        problem = _check_output_path(output, result)
        if problem:
            _err(problem)
            return EXIT_ERROR
        report = {"scan": json.loads(result.model_dump_json()), "patches": batch.to_report()}
        try:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        except OSError as exc:
            _err(f"could not write report: {safe_error_message(exc)}")
            return EXIT_ERROR
        print(f"Report written to {_show(output)}")

    if not result.ok:
        return EXIT_ERROR
    return EXIT_OK if batch.all_succeeded else EXIT_FINDINGS


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if args.command == "scan":
        return _cmd_scan(args)
    if args.command == "patch":
        return _cmd_patch(args)
    return EXIT_ERROR  # pragma: no cover - argparse enforces a command


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
