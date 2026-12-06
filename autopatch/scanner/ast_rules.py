"""AutoPatch's own AST checks for gaps Bandit does not cover (parse only).

Source is parsed with ``ast`` and never imported or executed. Each check
returns :class:`AstHit` objects that the scanner converts exactly like Bandit
results (rule IDs are listed in ``rule_mapping.AST_RULES``):

* ``AP105``: a string literal bound to a key/secret-looking name that
  Bandit's password check ignores (``api_key``, ``private_key``,
  ``client_secret`` ...). Text values bound to names Bandit already checks
  are skipped; *bytes* values are not, because Bandit B105-B107 only check
  text (``password = b"..."`` would otherwise be reported by neither). If
  Bandit does report the same line, the scanner drops the duplicate.
* ``AP106``: a string literal in a well-known access-token format (GitHub,
  AWS, Slack, Google, OpenAI, Groq, JWT, PEM private key), whatever its name.
* ``AP301``: ``yaml.unsafe_load`` / ``unsafe_load_all``, and ``yaml.load_all``
  without a safe loader (``yaml.load`` itself is Bandit B506).
* ``AP302``: ``numpy.load(..., allow_pickle=True)``.
* ``AP303``: ``joblib.load`` (pickle-based).

Imports are resolved, so ``import numpy as np`` / ``from yaml import
unsafe_load as ul`` are recognised. ``# nosec`` comments are honoured the
same way Bandit honours them unless ``ignore_nosec`` is set.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass

from autopatch.common.sensitive import STRONG, looks_like_token, name_strength
from autopatch.common.source import ParsedSource

CWE_HARDCODED_CREDENTIALS = 798
CWE_DESERIALIZATION = 502
MIN_SECRET_CHARS = 8

# Bandit B105-B107's own name rule: those names are left to Bandit, so the
# same literal is never reported twice.
_BANDIT_WORDS = r"(pas+wo?r?d|pass(phrase)?|pwd|token|secrete?)"
BANDIT_PASSWORD_NAME = re.compile(rf"(^{_BANDIT_WORDS}$|_{_BANDIT_WORDS}_|^{_BANDIT_WORDS}_|_{_BANDIT_WORDS}$)", re.I)
_AUTH_PREFIX = re.compile(r"^(?:bearer|basic|token)\s+", re.I)
_NOSEC = re.compile(r"#\s*nosec\b:?([^#\r\n]*)", re.I)

_SAFE_YAML_LOADERS = frozenset({"SafeLoader", "CSafeLoader", "BaseLoader", "CBaseLoader"})
_YAML_ALWAYS_UNSAFE = frozenset({"yaml.unsafe_load", "yaml.unsafe_load_all"})
_JOBLIB_LOADERS = frozenset({"joblib.load", "sklearn.externals.joblib.load"})


@dataclass(frozen=True)
class AstHit:
    rule_id: str
    line: int
    end_line: int
    col: int
    text: str
    severity: str  # LOW / MEDIUM / HIGH
    confidence: str  # LOW / MEDIUM / HIGH
    cwe_id: int


def run_ast_rules(parsed: ParsedSource, *, ignore_nosec: bool = False) -> list[AstHit]:
    """All AutoPatch AST findings in one parsed file (empty if it does not parse)."""
    if parsed.tree is None:
        return []
    aliases = _import_aliases(parsed.tree)
    hits = [*_deserialization_hits(parsed.tree, aliases), *_credential_hits(parsed.tree)]
    if not ignore_nosec:
        hits = [h for h in hits if not _suppressed(parsed.lines, h)]
    unique = {(h.rule_id, h.line, h.col): h for h in hits}
    return sorted(unique.values(), key=lambda h: (h.line, h.col, h.rule_id))


# -- deserialization ---------------------------------------------------------------


def _import_aliases(tree: ast.AST) -> dict[str, str]:
    """Local name -> fully qualified name, from every import in the file."""
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    aliases[alias.asname] = alias.name
                else:
                    top = alias.name.split(".")[0]
                    aliases[top] = top
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for alias in node.names:
                aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"
    return aliases


def qualified_name(func: ast.AST, aliases: dict[str, str]) -> str | None:
    """``np.load`` -> ``numpy.load`` (after import aliases); None if dynamic."""
    parts: list[str] = []
    while isinstance(func, ast.Attribute):
        parts.append(func.attr)
        func = func.value
    if not isinstance(func, ast.Name):
        return None
    parts.append(aliases.get(func.id, func.id))
    return ".".join(reversed(parts))


def _arg(call: ast.Call, position: int, keyword: str) -> ast.AST | None:
    for kw in call.keywords:
        if kw.arg == keyword:
            return kw.value
    return call.args[position] if len(call.args) > position else None


def _is_true(node: ast.AST | None) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


def _loader_name(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Name):
        return node.id
    return None


def _deserialization_hits(tree: ast.AST, aliases: dict[str, str]) -> list[AstHit]:
    hits = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = qualified_name(node.func, aliases)
        if name is None:
            continue
        hit = None
        if name in _YAML_ALWAYS_UNSAFE:
            hit = ("AP301", f"Use of {name}, which can construct arbitrary Python objects.", "HIGH")
        elif name == "yaml.load_all" and _loader_name(_arg(node, 1, "Loader")) not in _SAFE_YAML_LOADERS:
            hit = ("AP301", "Use of yaml.load_all without SafeLoader; it can construct arbitrary objects.", "HIGH")
        elif name == "numpy.load" and _is_true(_arg(node, 2, "allow_pickle")):
            hit = ("AP302", "numpy.load with allow_pickle=True can execute code from pickled data.", "HIGH")
        elif name in _JOBLIB_LOADERS:
            hit = ("AP303", "joblib.load unpickles its input and can execute code from untrusted files.", "MEDIUM")
        if hit:
            rule_id, text, confidence = hit
            hits.append(_hit(rule_id, node, text, "MEDIUM", confidence, CWE_DESERIALIZATION))
    return hits


# -- credentials ----------------------------------------------------------------------


def _target_name(target: ast.AST) -> str | None:
    if isinstance(target, ast.Name):
        return target.id
    if isinstance(target, ast.Attribute):
        return target.attr
    if isinstance(target, ast.Subscript):
        key = target.slice
        if isinstance(key, ast.Constant) and isinstance(key.value, str):
            return key.value
    return None


def _named_values(tree: ast.AST) -> list[tuple[str | None, ast.AST | None]]:
    """``(name, value)`` for assignments, keyword arguments, parameter
    defaults and string-keyed dictionary entries."""
    pairs: list[tuple[str | None, ast.AST | None]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            pairs += [(_target_name(t), node.value) for t in node.targets]
        elif isinstance(node, ast.AnnAssign):
            pairs.append((_target_name(node.target), node.value))
        elif isinstance(node, ast.Call):
            pairs += [(kw.arg, kw.value) for kw in node.keywords if kw.arg]
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            args = node.args
            positional = [*args.posonlyargs, *args.args]
            pairs += list(zip((a.arg for a in positional[len(positional) - len(args.defaults):]), args.defaults))
            pairs += [(a.arg, d) for a, d in zip(args.kwonlyargs, args.kw_defaults) if d is not None]
        elif isinstance(node, ast.Dict):
            pairs += [
                (k.value, v) for k, v in zip(node.keys, node.values)
                if isinstance(k, ast.Constant) and isinstance(k.value, str)
            ]  # fmt: skip
    return pairs


def _str_value(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
        value = node.value
        return value if isinstance(value, str) else value.decode("latin-1")
    return None


def looks_like_secret_value(value: str) -> bool:
    """A literal that could be a real secret, not a label or URL."""
    value = _AUTH_PREFIX.sub("", value.strip())
    if len(value) < MIN_SECRET_CHARS or any(c.isspace() for c in value):
        return False
    if value.lower().startswith(("http://", "https://", "file://")) or "{" in value or "%" in value:
        return False
    return len(set(value)) > 2  # not "********" / "xxxxxxxx"


def _credential_hits(tree: ast.AST) -> list[AstHit]:
    hits: list[AstHit] = []
    named: set[int] = set()
    for name, value in _named_values(tree):
        text = _str_value(value)
        if text is None or not name:
            continue  # not a literal
        is_bytes = isinstance(value, ast.Constant) and isinstance(value.value, bytes)
        if BANDIT_PASSWORD_NAME.search(name) and not is_bytes:
            continue  # text values under these names are Bandit B105-B107's
        if name_strength(name) == STRONG and looks_like_secret_value(text):
            named.add(id(value))
            hits.append(_hit("AP105", value, f"Possible hardcoded secret assigned to {name}.",  # type: ignore[arg-type]
                             "LOW", "MEDIUM", CWE_HARDCODED_CREDENTIALS))  # fmt: skip
    for node in ast.walk(tree):
        text = _str_value(node)
        if text is not None and id(node) not in named and looks_like_token(text):
            hits.append(_hit("AP106", node, "String literal in a known access-token format.",
                             "MEDIUM", "HIGH", CWE_HARDCODED_CREDENTIALS))  # fmt: skip
    return hits


# -- helpers --------------------------------------------------------------------------


def _hit(rule_id: str, node: ast.AST, text: str, severity: str, confidence: str, cwe: int) -> AstHit:
    line = node.lineno  # type: ignore[attr-defined]
    return AstHit(
        rule_id=rule_id,
        line=line,
        end_line=getattr(node, "end_lineno", None) or line,
        col=node.col_offset,  # type: ignore[attr-defined]
        text=text,
        severity=severity,
        confidence=confidence,
        cwe_id=cwe,
    )


def _suppressed(lines: tuple[str, ...], hit: AstHit) -> bool:
    """``# nosec`` on the hit's first line, with no rule list or one naming it."""
    if not 1 <= hit.line <= len(lines):
        return False
    match = _NOSEC.search(lines[hit.line - 1])
    if not match:
        return False
    listed = {part.strip().upper() for part in re.split(r"[,\s]+", match.group(1)) if part.strip()}
    listed = {item for item in listed if re.fullmatch(r"(B|AP)\d{3}", item)}
    return not listed or hit.rule_id in listed
