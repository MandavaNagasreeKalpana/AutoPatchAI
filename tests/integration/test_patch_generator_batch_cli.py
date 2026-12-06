"""Patch Generator over a whole scan: rule guidance, batch runner and the
``autopatch patch`` command. Real Bandit; the real GroqClient over a fake
SDK (no network). Secrets are synthetic."""

from __future__ import annotations

import json
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from autopatch import cli
from autopatch.config import Settings
from autopatch.llm import GroqClient
from autopatch.patch_generator import (
    PatchGeneratorAgent,
    SourceReadError,
    build_messages,
    build_patch_context,
    generate_for_scan,
    read_project_file,
)
from autopatch.patch_generator import batch as batch_mod
from autopatch.patch_generator.errors import PatchLLMError
from autopatch.patch_generator.prompts import RULE_GUIDANCE
from autopatch.scanner import ScannerAgent

SECRET = "SYNTH_batch_pw_0123456789"
R = '"***REDACTED***"'

FILES = {
    "db.py": (
        "import sqlite3\n"
        "\n"
        "\n"
        "def find(conn, name):\n"
        "    return conn.execute(\"SELECT * FROM users WHERE name = '%s'\" % name).fetchall()\n"
    ),
    "cache.py": (
        "import numpy as np\n"
        "\n"
        "\n"
        "def read(path):\n"
        "    return np.load(path, allow_pickle=True)\n"
    ),
    "settings.py": f"import os\n\nDB_PASSWORD = \"{SECRET}\"\n",
}
DIFFS = {
    "db.py": (
        "@@ -5,1 +5,1 @@\n"
        "-    return conn.execute(\"SELECT * FROM users WHERE name = '%s'\" % name).fetchall()\n"
        "+    return conn.execute(\"SELECT * FROM users WHERE name = ?\", (name,)).fetchall()\n"
    ),
    "cache.py": (
        "@@ -5,1 +5,1 @@\n"
        "-    return np.load(path, allow_pickle=True)\n"
        "+    return np.load(path, allow_pickle=False)\n"
    ),
    "settings.py": (
        "@@ -3,1 +3,1 @@\n"
        f"-DB_PASSWORD = {R}\n"
        "+DB_PASSWORD = os.environ[\"DB_PASSWORD\"]\n"
    ),
}


class RoutingSDK:
    """Fake Groq SDK: answers each request with the diff for its finding."""

    def __init__(self, scan, diffs: dict[str, str], broken: frozenset[str] = frozenset()):
        self.by_id = {f.finding_id: f for f in scan.findings}
        self.diffs = diffs
        self.broken = broken  # file paths whose reply does not apply
        self.calls: list[dict] = []
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._create))

    def _create(self, **kwargs):
        self.calls.append(kwargs)
        user = kwargs["messages"][-1]["content"]
        finding = self.by_id[re.search(r"- finding_id: (\S+)", user).group(1)]
        hunks = self.diffs[finding.file_path]
        if finding.file_path in self.broken:
            hunks = hunks.replace("-    return", "-    return nothing")
        reply = {
            "finding_id": finding.finding_id,
            "category": finding.category.value,
            "vulnerability_summary": "Synthetic vulnerability.",
            "remediation_rationale": "Minimal safe replacement.",
            "unified_diff": f"--- a/{finding.file_path}\n+++ b/{finding.file_path}\n{hunks}",
            "security_improvements": ["Removes the unsafe construct."],
            "assumptions": [],
            "limitations": [],
            "new_dependencies": [],
            "confidence": 0.7,
        }
        choice = SimpleNamespace(message=SimpleNamespace(content=json.dumps(reply)), finish_reason="stop")
        usage = SimpleNamespace(prompt_tokens=10, completion_tokens=5, total_tokens=15)
        return SimpleNamespace(id="x", model="test-model", choices=[choice], usage=usage)

    def sent(self) -> str:
        return "\n".join(m["content"] for call in self.calls for m in call["messages"])


def make_project(tmp_path: Path, files: dict[str, str] = FILES) -> Path:
    root = tmp_path / "proj"
    for rel, code in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(code.encode("utf-8"))
    return root


def agent_for(sdk) -> PatchGeneratorAgent:
    settings = Settings(groq_api_key="test-api-key-not-real-0000", groq_model="test-model")
    return PatchGeneratorAgent(GroqClient(settings, sdk_client=sdk))


@pytest.fixture
def scanned(tmp_path):
    root = make_project(tmp_path)
    return root, ScannerAgent().scan(root)


# -- rule-specific guidance -------------------------------------------------------


@pytest.mark.parametrize(
    ("code", "rule", "phrase"),
    [
        ("import torch\n\n\ndef r(p):\n    return torch.load(p)\n", "B614", "weights_only=True"),
        ("import numpy as np\n\n\ndef r(p):\n    return np.load(p, allow_pickle=True)\n", "AP302",
         "allow_pickle=False"),
        ("import joblib\n\n\ndef r(p):\n    return joblib.load(p)\n", "AP303", "joblib.load unpickles"),
        ("import yaml\n\n\ndef r(s):\n    return yaml.unsafe_load(s)\n", "AP301", "yaml.safe_load"),
    ],
)  # fmt: skip
def test_rule_specific_guidance_reaches_the_prompt(tmp_path, code, rule, phrase):
    root = make_project(tmp_path, {"m.py": code})
    finding = ScannerAgent().scan(root).findings[0]
    assert finding.rule_id == rule
    user = build_messages(build_patch_context(finding, code))[1].content
    guidance = next(line for line in user.splitlines() if line.startswith("REMEDIATION GUIDANCE"))
    assert phrase in guidance and RULE_GUIDANCE[rule] in guidance


def test_rules_without_extra_guidance_get_category_guidance_only(scanned):
    root, result = scanned
    sqli = next(f for f in result.findings if f.rule_id == "B608")
    user = build_messages(build_patch_context(sqli, FILES["db.py"]))[1].content
    assert not any(text in user for text in RULE_GUIDANCE.values())


# -- batch runner ------------------------------------------------------------------


def test_dry_run_builds_every_context_without_llm(scanned):
    root, result = scanned
    batch = generate_for_scan(result, dry_run=True)
    assert batch.counts == {"generated": 0, "ready": 3, "failed": 0, "skipped": 0}
    assert batch.all_succeeded and batch.patched_sources == {}
    creds = next(o for o in batch.outcomes if o.rule_id == "B105")
    assert creds.notes  # the hidden-secret note is reported


def test_batch_generates_one_candidate_per_finding(scanned):
    root, result = scanned
    sdk = RoutingSDK(result, DIFFS)
    batch = generate_for_scan(result, agent_for(sdk))
    assert batch.counts["generated"] == 3 and batch.all_succeeded
    assert len(sdk.calls) == 3
    assert SECRET not in sdk.sent()
    report_text = json.dumps(batch.to_report())
    assert SECRET not in report_text and report_text.count('"verified": false') == 4
    # Real patched files exist only in memory, keyed by patch_id.
    revealed = {p.target_file: p.reveal_for_verification() for p in batch.patched_sources.values()}
    assert "allow_pickle=False" in revealed["cache.py"]
    assert 'os.environ["DB_PASSWORD"]' in revealed["settings.py"] and SECRET not in revealed["settings.py"]
    assert "PatchedSource" not in report_text
    for name in FILES:  # the project itself is never modified
        assert (root / name).read_bytes() == FILES[name].encode()


def test_one_failure_does_not_stop_the_batch(scanned):
    root, result = scanned
    batch = generate_for_scan(result, agent_for(RoutingSDK(result, DIFFS, broken=frozenset({"cache.py"}))))
    statuses = {o.file_path: (o.status, o.error_type) for o in batch.outcomes}
    assert statuses["cache.py"] == ("failed", "DiffApplyError")
    assert statuses["db.py"][0] == statuses["settings.py"][0] == "generated"
    assert not batch.all_succeeded


def test_quota_exhaustion_skips_the_rest(scanned):
    root, result = scanned

    class QuotaAgent:
        calls = 0

        def generate(self, finding, source):
            QuotaAgent.calls += 1
            raise PatchLLMError("Groq quota exhausted.", llm_error="LLMRateLimitError", quota_exhausted=True)

    batch = generate_for_scan(result, QuotaAgent())
    assert QuotaAgent.calls == 1
    assert [o.status for o in batch.outcomes] == ["failed", "skipped", "skipped"]
    assert "quota" in batch.outcomes[1].error


def test_limit_and_finding_selection(scanned):
    root, result = scanned
    first, second = result.findings[0].finding_id, result.findings[1].finding_id
    selected = generate_for_scan(result, dry_run=True, finding_ids=[second])
    assert [o.finding_id for o in selected.outcomes] == [second]
    limited = generate_for_scan(result, dry_run=True, limit=1)
    assert [o.status for o in limited.outcomes] == ["ready", "skipped", "skipped"]
    assert limited.outcomes[0].finding_id == first


def test_unexpected_errors_are_type_only(scanned):
    root, result = scanned

    class Exploding:
        def generate(self, finding, source):
            raise RuntimeError(SECRET)

    batch = generate_for_scan(result, Exploding())
    assert all(o.error_type == "RuntimeError" for o in batch.outcomes)
    assert SECRET not in json.dumps(batch.to_report())


def test_stale_source_is_reported_per_finding(scanned):
    root, result = scanned
    (root / "db.py").write_bytes(FILES["db.py"].replace("users", "accounts").encode())
    batch = generate_for_scan(result, dry_run=True)
    db = next(o for o in batch.outcomes if o.file_path == "db.py")
    assert (db.status, db.error_type) == ("failed", "SourceMismatchError")


def test_agent_required_unless_dry_run(scanned):
    with pytest.raises(ValueError):
        generate_for_scan(scanned[1])


def test_read_project_file_stays_inside_the_project(tmp_path, monkeypatch):
    root = make_project(tmp_path, {"a.py": "x = 1\n", "pkg/b.py": "y = 2\n"})
    (tmp_path / "outside.py").write_text("z = 3\n")
    assert read_project_file(root, "pkg/b.py") == "y = 2\n"
    for bad in ("../outside.py", "missing.py", "pkg"):
        with pytest.raises(SourceReadError) as info:
            read_project_file(root, bad)
        assert info.value.__context__ is None
    monkeypatch.setattr(batch_mod, "MAX_SOURCE_BYTES", 3)
    with pytest.raises(SourceReadError, match="too large"):
        read_project_file(root, "a.py")


# -- autopatch patch -----------------------------------------------------------------


@pytest.fixture
def no_groq_env(monkeypatch, tmp_path):
    for name in ("GROQ_API_KEY", "GROQ_MODEL"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(tmp_path)  # no .env file here


def test_cli_dry_run_writes_a_report_without_secrets(tmp_path, capsys, no_groq_env):
    root = make_project(tmp_path)
    report = tmp_path / "out" / "patches.json"
    assert cli.main(["patch", str(root), "--dry-run", "-o", str(report)]) == cli.EXIT_OK
    out = capsys.readouterr().out
    assert "3 ready (dry run)" in out and "UNVERIFIED" in out
    data = json.loads(report.read_text(encoding="utf-8"))
    assert data["patches"]["dry_run"] is True and data["patches"]["counts"]["ready"] == 3
    assert len(data["scan"]["findings"]) == 3
    assert SECRET not in report.read_text(encoding="utf-8")


def test_cli_without_groq_config_stops_before_scanning(tmp_path, capsys, no_groq_env, monkeypatch):
    monkeypatch.setattr(cli, "ScannerAgent", lambda **kw: pytest.fail("scan must not run"))
    assert cli.main(["patch", str(make_project(tmp_path))]) == cli.EXIT_ERROR
    err = capsys.readouterr().err
    assert "GROQ_API_KEY" in err and "--dry-run" in err


def _fake_groq(monkeypatch, broken=frozenset()):
    """Route `autopatch patch` to a fake Groq SDK built from the real scan."""

    class _FakeHolder:
        sdk = None

    original_scan = ScannerAgent.scan

    def scan(self, root):
        result = original_scan(self, root)
        _FakeHolder.sdk = RoutingSDK(result, DIFFS, broken)
        return result

    monkeypatch.setattr(cli.PatchGeneratorAgent, "from_settings", staticmethod(lambda s, **k: _Lazy(_FakeHolder)))
    monkeypatch.setattr(ScannerAgent, "scan", scan)
    monkeypatch.setenv("GROQ_API_KEY", "test-api-key-not-real-0000")
    monkeypatch.setenv("GROQ_MODEL", "test-model")
    return _FakeHolder


class _Lazy:
    """Agent stand-in that builds the real agent once the fake SDK exists."""

    def __init__(self, holder):
        self.holder = holder

    def generate(self, finding, source, **kwargs):
        return agent_for(self.holder.sdk).generate(finding, source, **kwargs)


def test_cli_generates_candidates_and_never_writes_the_project(tmp_path, capsys, no_groq_env, monkeypatch):
    holder = _fake_groq(monkeypatch)
    root = make_project(tmp_path)
    report = tmp_path / "patches.json"
    assert cli.main(["patch", str(root), "-o", str(report)]) == cli.EXIT_OK
    out = capsys.readouterr().out
    assert "3 generated" in out
    text = report.read_text(encoding="utf-8")
    assert SECRET not in text and SECRET not in holder.sdk.sent()
    assert json.loads(text)["patches"]["counts"]["generated"] == 3
    for name in FILES:
        assert (root / name).read_bytes() == FILES[name].encode()


def test_cli_exit_code_reports_failed_findings(tmp_path, capsys, no_groq_env, monkeypatch):
    _fake_groq(monkeypatch, broken=frozenset({"db.py"}))
    root = make_project(tmp_path)
    assert cli.main(["patch", str(root)]) == cli.EXIT_FINDINGS
    assert "[failed   ] db.py:5  B608 - DiffApplyError" in capsys.readouterr().out


def test_cli_refuses_to_overwrite_a_scanned_file(tmp_path, capsys, no_groq_env):
    root = make_project(tmp_path, {**FILES, "report.json.py": "x = 1\n"})
    target = root / "db.py"
    assert cli.main(["patch", str(root), "--dry-run", "-o", str(target)]) == cli.EXIT_ERROR
    assert target.read_bytes() == FILES["db.py"].encode()


def test_cli_limit_option(tmp_path, capsys, no_groq_env):
    root = make_project(tmp_path)
    assert cli.main(["patch", str(root), "--dry-run", "--limit", "1"]) == cli.EXIT_FINDINGS
    assert "1 ready (dry run), 0 failed, 2 skipped" in capsys.readouterr().out
    with pytest.raises(SystemExit):
        cli.main(["patch", str(root), "--dry-run", "--limit", "0"])
