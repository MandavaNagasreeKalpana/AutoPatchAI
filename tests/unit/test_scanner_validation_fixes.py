"""Regressions for the Scanner validation findings (2026-12-06).

Bug 1: build_context walked the whole syntax tree once per finding, so a file
with many findings took time proportional to findings x file size.
Bug 2: ``password = b"..."`` was reported by neither Bandit (text only) nor
AP105 (which deferred every password-style name to Bandit).
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from autopatch.common.source import parse_source
from autopatch.patch_generator import build_patch_context
from autopatch.scanner import ScannerAgent
from autopatch.scanner import ast_context
from autopatch.scanner.ast_context import AstIndex, build_context, node_span
from autopatch.scanner.ast_rules import run_ast_rules

# -- bug 1: one index per file, identical results ------------------------------------

TRICKY = '''import functools


def deco(f):
    return f


class Outer:
    """Doc."""

    class Inner:
        @deco
        @functools.lru_cache
        def method(self, x):
            if x: return x
            for i in range(3):
                while i:
                    i -= 1
            return None

    async def run(self):
        async with self.lock:
            await self.go()


def top(a, b):
    try:
        return a / b
    except ZeroDivisionError:
        return 0
    finally:
        pass


x = 1; y = 2
'''


def _old_enclosing_scopes(tree, line, end_line):
    """The walk-per-call implementation this fix replaced (reference)."""
    def contains(n):
        start, end = node_span(n)
        return start <= line and end_line <= end

    def size(n):
        start, end = node_span(n)
        return end - start + 1

    scopes = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
              and contains(n)]  # fmt: skip
    return sorted(scopes, key=size, reverse=True)


def _old_innermost_statement(tree, line, end_line):
    def size(n):
        start, end = node_span(n)
        return end - start + 1

    stmts = [n for n in ast.walk(tree) if isinstance(n, ast.stmt) and node_span(n)[0] <= line <= end_line <= node_span(n)[1]]
    return min(stmts, key=size) if stmts else None


def test_index_matches_the_previous_tree_walk_for_every_line_range():
    parsed = parse_source(TRICKY)
    index = AstIndex.build(parsed.tree)
    total = len(parsed.lines)
    for line in range(1, total + 1):
        for end in range(line, min(total, line + 4) + 1):
            assert index.enclosing_scopes(line, end) == _old_enclosing_scopes(parsed.tree, line, end), (line, end)
            assert index.innermost_statement(line, end) is _old_innermost_statement(parsed.tree, line, end), (line, end)
            assert build_context(parsed, line, end, index=index) == build_context(parsed, line, end), (line, end)


def test_one_line_if_return_tie_resolves_like_before():
    parsed = parse_source(TRICKY)
    line = next(i for i, text in enumerate(parsed.lines, 1) if "if x: return x" in text)
    stmt = AstIndex.build(parsed.tree).innermost_statement(line, line)
    assert isinstance(stmt, ast.If)  # outer statement first in walk order, as before


def _many_findings(n: int) -> str:
    body = [f"def q{i}(c, n):\n    return c.execute(\"SELECT * FROM t{i} WHERE n = '%s'\" % n)\n" for i in range(n)]
    return "import sqlite3\n\n\n" + "\n".join(body)


def test_scan_builds_one_index_per_file(tmp_path, monkeypatch):
    calls: list[int] = []
    original = AstIndex.build.__func__

    def counting(cls, tree):
        calls.append(1)
        return original(cls, tree)

    monkeypatch.setattr(AstIndex, "build", classmethod(counting))
    (tmp_path / "a.py").write_text(_many_findings(120))
    (tmp_path / "b.py").write_text(_many_findings(5))
    result = ScannerAgent().scan(tmp_path)
    assert len(result.findings) == 125
    assert len(calls) == 2  # not one per finding


def test_scan_no_longer_walks_the_tree_per_finding(tmp_path, monkeypatch):
    """The old per-call helpers must not be on the scan path."""
    def forbidden(*args, **kwargs):
        raise AssertionError("per-finding tree walk")

    monkeypatch.setattr(ast_context, "enclosing_scopes", forbidden)
    monkeypatch.setattr(ast_context, "innermost_statement", forbidden)
    (tmp_path / "a.py").write_text(_many_findings(30))
    assert len(ScannerAgent().scan(tmp_path).findings) == 30


# -- bug 2: bytes credentials ---------------------------------------------------------


def hits(code: str) -> list[tuple[str, int]]:
    return [(h.rule_id, h.line) for h in run_ast_rules(parse_source(code))]


@pytest.mark.parametrize(
    "code",
    [
        'password = b"SYNTH_bytes_assign_0001"\n',
        'db_token = b"SYNTH_bytes_token_0002"\n',
        'connect(password=b"SYNTH_bytes_kw_0003")\n',
        'def f(password=b"SYNTH_bytes_default_04"):\n    return password\n',
    ],
)
def test_bytes_password_is_reported_by_ap105(code):
    assert hits(code) == [("AP105", 1)]


def test_text_password_is_still_left_to_bandit():
    assert hits('password = "SYNTH_text_value_0001"\n') == []


def test_bytes_credentials_with_real_bandit(tmp_path: Path):
    code = (
        'password = b"SYNTH_bytes_assign_0001"\n'
        'CFG = {"password": b"SYNTH_bytes_dict_0002"}\n'  # Bandit B105 does flag this one
        'secret = "SYNTH_text_secret_0003"\n'
    )
    (tmp_path / "creds.py").write_bytes(code.encode())
    result = ScannerAgent().scan(tmp_path)
    assert [(f.rule_id, f.line) for f in result.findings] == [("AP105", 1), ("B105", 2), ("B105", 3)]
    assert "SYNTH" not in result.model_dump_json()
    bytes_finding = result.findings[0]
    context = build_patch_context(bytes_finding, code)  # the Patch Generator accepts it
    assert "SYNTH" not in context.render_excerpts() and context.fallback_redaction is False
