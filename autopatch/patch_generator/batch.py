"""Run the Patch Generator over every supported finding of a scan.

Files are read read-only from the scanned project (never written, imported
or executed). Each finding is processed on its own: one failure is recorded
and the batch continues. Every candidate is generated against the file as it
was scanned, so candidates for the same file are independent of each other;
apply one, then rescan before applying another.

Outputs follow the agent's split:

* :meth:`BatchResult.to_report` is report-safe (redacted candidates, error
  types and safe messages only) and may be written to JSON.
* :attr:`BatchResult.patched_sources` holds the execution-only
  :class:`~autopatch.patch_generator.schema.PatchedSource` objects for the
  future Verification Agent. They are never part of the report.
"""

from __future__ import annotations

import os
from collections import Counter
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from autopatch.common.source import decode_source
from autopatch.models import Finding, ScanResult

from .context import MAX_SOURCE_CHARS, build_patch_context
from .errors import PatchGenerationError, PatchLLMError
from .prompts import build_messages
from .schema import PatchCandidate, PatchedSource

GENERATED = "generated"  # an UNVERIFIED candidate patch was produced
READY = "ready"  # dry run: context and prompt were built, no LLM call
FAILED = "failed"
SKIPPED = "skipped"

MAX_SOURCE_BYTES = 4 * MAX_SOURCE_CHARS  # UTF-8 upper bound for the context limit

SourceReader = Callable[[Path, str], str]


class SourceReadError(PatchGenerationError):
    """The finding's file could not be read safely from the scanned project."""


@dataclass(frozen=True)
class FindingOutcome:
    """What happened to one finding. Contains no source code."""

    finding_id: str
    rule_id: str
    category: str
    file_path: str
    line: int
    status: str
    error_type: str | None = None
    error: str | None = None
    candidate: PatchCandidate | None = None
    notes: tuple[str, ...] = ()

    def to_report(self) -> dict[str, Any]:
        report: dict[str, Any] = {
            "finding_id": self.finding_id,
            "rule_id": self.rule_id,
            "category": self.category,
            "file_path": self.file_path,
            "line": self.line,
            "status": self.status,
        }
        if self.error_type:
            report["error"] = {"type": self.error_type, "message": self.error}
        if self.notes:
            report["notes"] = list(self.notes)
        if self.candidate is not None:
            report["candidate"] = candidate_report(self.candidate)
        return report


@dataclass(frozen=True, repr=False)
class BatchResult:
    project_root: str
    dry_run: bool
    outcomes: tuple[FindingOutcome, ...]
    # Execution-only, keyed by patch_id. Never serialized (see module docstring).
    patched_sources: Mapping[str, PatchedSource] = field(default_factory=dict)

    @property
    def counts(self) -> dict[str, int]:
        counts = Counter(o.status for o in self.outcomes)
        return {status: counts.get(status, 0) for status in (GENERATED, READY, FAILED, SKIPPED)}

    @property
    def all_succeeded(self) -> bool:
        return all(o.status in (GENERATED, READY) for o in self.outcomes)

    def to_report(self) -> dict[str, Any]:
        return {
            "project_root": self.project_root,
            "dry_run": self.dry_run,
            "verified": False,  # candidates are never verified by this agent
            "counts": self.counts,
            "outcomes": [o.to_report() for o in self.outcomes],
        }

    def __repr__(self) -> str:
        return f"BatchResult(dry_run={self.dry_run}, counts={self.counts})"


def candidate_report(candidate: PatchCandidate) -> dict[str, Any]:
    """JSON-safe view of a report-safe candidate."""
    return {
        "patch": candidate.patch.model_dump(mode="json"),
        "proposal": candidate.proposal.model_dump(mode="json"),
        "warnings": list(candidate.warnings),
        "usage": candidate.usage.model_dump(mode="json"),
        "llm_attempts": candidate.llm_attempts,
        "verified": False,
    }


def read_project_file(root: Path, relative: str) -> str:
    """Read ``relative`` under ``root``: a regular file that resolves inside
    the root, within the size limit. Read-only."""
    try:
        base = root.resolve(strict=True)
        path = (base / relative).resolve(strict=True)
    except OSError:
        path = None
    if path is None or not path.is_relative_to(base):
        raise SourceReadError(f"{relative} is missing or resolves outside the scanned project.")
    if path.is_symlink() or not path.is_file():
        raise SourceReadError(f"{relative} is not a regular file.")
    size = os.path.getsize(path)
    if size > MAX_SOURCE_BYTES:
        raise SourceReadError(f"{relative} is too large to patch ({size} bytes).")
    data: bytes | None = None
    try:
        data = path.read_bytes()
    except OSError:
        data = None
    if data is None:  # raised outside the handler: no chained OS error
        raise SourceReadError(f"{relative} could not be read.")
    return decode_source(data)


def generate_for_scan(
    scan: ScanResult,
    agent: Any | None = None,
    *,
    dry_run: bool = False,
    finding_ids: Iterable[str] | None = None,
    limit: int | None = None,
    read_source: SourceReader = read_project_file,
) -> BatchResult:
    """Generate one candidate per supported finding in ``scan``.

    ``agent`` is a :class:`~autopatch.patch_generator.PatchGeneratorAgent`
    (not needed for ``dry_run``, which builds every context and prompt but
    never calls the LLM). ``finding_ids`` selects findings; ``limit`` caps
    how many are processed (the rest are recorded as skipped). If Groq
    reports that the quota is exhausted, the remaining findings are skipped.
    """
    if agent is None and not dry_run:
        raise ValueError("a PatchGeneratorAgent is required unless dry_run=True")
    root = Path(scan.project_root)
    wanted = set(finding_ids) if finding_ids is not None else None
    findings = [f for f in scan.findings if wanted is None or f.finding_id in wanted]

    outcomes: list[FindingOutcome] = []
    patched: dict[str, PatchedSource] = {}
    sources: dict[str, str | SourceReadError] = {}
    stop_reason: str | None = None

    for index, finding in enumerate(findings):
        if stop_reason is None and limit is not None and index >= limit:
            stop_reason = f"not processed: limit of {limit} finding(s) reached"
        if stop_reason is not None:
            outcomes.append(_outcome(finding, SKIPPED, reason=stop_reason))
            continue
        outcome, generation, quota_exhausted = _process(finding, root, agent, dry_run, read_source, sources)
        outcomes.append(outcome)
        if generation is not None:
            patched[generation.patched_source.patch_id] = generation.patched_source
        if quota_exhausted:
            stop_reason = "not processed: the LLM quota is exhausted"

    return BatchResult(str(root), dry_run, tuple(outcomes), patched)


def _process(
    finding: Finding,
    root: Path,
    agent: Any | None,
    dry_run: bool,
    read_source: SourceReader,
    sources: dict[str, str | SourceReadError],
) -> tuple[FindingOutcome, Any | None, bool]:
    """``(outcome, PatchGeneration or None, quota_exhausted)``."""
    problem: FindingOutcome | None = None
    quota = False
    try:
        if finding.file_path not in sources:
            try:
                sources[finding.file_path] = read_source(root, finding.file_path)
            except SourceReadError as exc:
                sources[finding.file_path] = exc
        source = sources[finding.file_path]
        if isinstance(source, SourceReadError):
            return _outcome(finding, FAILED, error=source), None, False
        if dry_run:
            context = build_patch_context(finding, source)
            build_messages(context)  # also runs the prompt-level secret check
            return _outcome(finding, READY, notes=context.notes), None, False
        generation = agent.generate(finding, source)  # type: ignore[union-attr]
        return _outcome(finding, GENERATED, candidate=generation.candidate), generation, False
    except PatchGenerationError as exc:  # messages are safe by design
        problem = _outcome(finding, FAILED, error=exc)
        quota = isinstance(exc, PatchLLMError) and exc.quota_exhausted
    except Exception as exc:  # unexpected: type only, the message may quote source
        problem = _outcome(finding, FAILED, error_type=type(exc).__name__,
                           message="internal error; details withheld")  # fmt: skip
    return problem, None, quota


def _outcome(
    finding: Finding,
    status: str,
    *,
    error: BaseException | None = None,
    error_type: str | None = None,
    message: str | None = None,
    reason: str | None = None,
    candidate: PatchCandidate | None = None,
    notes: tuple[str, ...] = (),
) -> FindingOutcome:
    if error is not None:
        error_type, message = type(error).__name__, str(error)
    if reason is not None:
        error_type, message = "Skipped", reason
    return FindingOutcome(
        finding_id=finding.finding_id,
        rule_id=finding.rule_id,
        category=finding.category.value,
        file_path=finding.file_path,
        line=finding.line,
        status=status,
        error_type=error_type,
        error=message,
        candidate=candidate,
        notes=notes,  # a candidate's own warnings are reported with the candidate
    )
