"""Scanner gap fixes with real Bandit: B614 mapping, AutoPatch AST rules,
reported default-skipped folders, and the hand-off to the Patch Generator
(real GroqClient over a fake SDK, no network). Secrets are synthetic."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from autopatch import cli
from autopatch.config import Settings
from autopatch.llm import GroqClient
from autopatch.patch_generator import PatchGeneratorAgent, build_patch_context
from autopatch.patch_generator.errors import UnsafePatchError
from autopatch.scanner import ScannerAgent

GH_TOKEN = "ghp" + "_" + "G" * 36
R = '"***REDACTED***"'


class FakeSDK:
    def __init__(self, content: str):
        self.content = content
        self.calls: list[dict] = []
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._create))

    def _create(self, **kwargs):
        self.calls.append(kwargs)
        choice = SimpleNamespace(message=SimpleNamespace(content=self.content), finish_reason="stop")
        usage = SimpleNamespace(prompt_tokens=1, completion_tokens=1, total_tokens=2)
        return SimpleNamespace(id="x", model="test-model", choices=[choice], usage=usage)

    def sent(self) -> str:
        return "\n".join(m["content"] for call in self.calls for m in call["messages"])


def project(tmp_path: Path, files: dict[str, str]) -> Path:
    root = tmp_path / "proj"
    for rel, code in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(code.encode("utf-8"))
    return root


def scan(tmp_path: Path, code: str, **kwargs):
    return ScannerAgent(**kwargs).scan(project(tmp_path, {"app.py": code}))


def rules(result) -> list[tuple[str, int]]:
    return [(f.rule_id, f.line) for f in result.findings]


def generate(finding, source: str, hunks: str):
    reply = {
        "finding_id": finding.finding_id,
        "category": finding.category.value,
        "vulnerability_summary": "Synthetic test vulnerability.",
        "remediation_rationale": "Minimal safe replacement.",
        "unified_diff": f"--- a/{finding.file_path}\n+++ b/{finding.file_path}\n" + hunks,
        "security_improvements": ["Removes the unsafe construct."],
        "assumptions": [],
        "limitations": [],
        "new_dependencies": [],
        "confidence": 0.7,
    }
    sdk = FakeSDK(json.dumps(reply))
    settings = Settings(groq_api_key="test-api-key-not-real-0000", groq_model="test-model")
    return PatchGeneratorAgent(GroqClient(settings, sdk_client=sdk)).generate(finding, source), sdk


# -- detection with real Bandit ----------------------------------------------------

GAPS = (
    "import yaml\n"
    "import joblib\n"
    "import torch\n"
    "import numpy as np\n"
    "\n"
    "\n"
    "def load(blob, path):\n"
    "    a = yaml.unsafe_load(blob)\n"
    "    b = list(yaml.load_all(blob, Loader=yaml.Loader))\n"
    "    c = np.load(path, allow_pickle=True)\n"
    "    d = joblib.load(path)\n"
    "    e = torch.load(path)\n"
    "    f = torch.load(path, weights_only=True)\n"
    "    return a, b, c, d, e, f\n"
    "\n"
    "\n"
    "api_key = \"SYNTH_gap_key_0123456789\"\n"
    "private_key = \"SYNTH_gap_pk_0123456789\"\n"
    f"GH = \"{GH_TOKEN}\"\n"
)


def test_previously_missed_vulnerabilities_are_found(tmp_path):
    result = scan(tmp_path, GAPS)
    assert rules(result) == [
        ("AP301", 8), ("AP301", 9), ("AP302", 10), ("AP303", 11), ("B614", 12),
        ("AP105", 17), ("AP105", 18), ("AP106", 19),
    ]  # fmt: skip
    assert result.ignored_issues == [] and result.errors == []
    report = result.model_dump_json()
    for secret in ("SYNTH_gap_key", "SYNTH_gap_pk", GH_TOKEN):
        assert secret not in report
    by_rule = {f.rule_id: f for f in result.findings}
    assert by_rule["AP302"].scanner == "autopatch-ast" and by_rule["B614"].scanner == "bandit"
    assert "Detected by AutoPatch AST rule AP302 (numpy_load_allow_pickle), CWE-502." in by_rule["AP302"].explanation
    assert "Detected by Bandit B614" in by_rule["B614"].explanation
    assert [f.description for f in result.findings if f.rule_id == "AP105"] == [
        "Possible hardcoded secret assigned to api_key (literal value redacted)",
        "Possible hardcoded secret assigned to private_key (literal value redacted)",
    ]


def test_ast_rules_do_not_duplicate_bandit_findings(tmp_path):
    code = (
        f"password = \"{GH_TOKEN}\"\n"  # Bandit B105 and token format on one line
        "import yaml\n"
        "yaml.load(s, Loader=yaml.Loader)\n"  # Bandit B506 only
    )
    assert rules(scan(tmp_path, code)) == [("B105", 1), ("B506", 3)]


def test_ast_rules_can_be_switched_off(tmp_path):
    assert rules(scan(tmp_path, GAPS, ast_rules=False)) == [("B614", 12)]


def test_nosec_applies_to_ast_rules_and_ignore_nosec_overrides_it(tmp_path):
    code = "import joblib\nm = joblib.load(p)  # nosec\n"
    assert rules(scan(tmp_path, code)) == []
    assert rules(scan(tmp_path, code, ignore_nosec=True)) == [("AP303", 2)]


def test_benchmark_rule_set_is_unchanged():
    root = Path(__file__).resolve().parents[2] / "benchmarks" / "samples"
    result = ScannerAgent().scan(root)
    assert sorted(f.rule_id for f in result.findings) == sorted(
        ["B608", "B608", "B608", "B105", "B106", "B107", "B301", "B506", "B302"]
    )


# -- default-skipped folders are reported ------------------------------------------


def test_default_skipped_folders_with_python_are_reported(tmp_path, capsys):
    root = project(tmp_path, {
        "app.py": "x = 1\n",
        "build/generated.py": "import pickle\npickle.loads(b)\n",
        "env/lib/site.py": "y = 2\n",
        "dist/README.txt": "no python here\n",
        ".git/hooks/pre-commit.py": "z = 3\n",
        "legacy/old.py": "w = 4\n",
    })  # fmt: skip
    result = ScannerAgent(exclude=["legacy"]).scan(root)
    assert result.files_scanned == ["app.py"]
    assert {(s.file_path, s.reason) for s in result.skipped_files} == {
        ("build", "skipped by default (build output); scan this folder directly to include it"),
        ("env", "skipped by default (virtual environment); scan this folder directly to include it"),
    }  # dist has no Python, .git is never source, legacy was excluded by the user
    assert result.ok
    cli.main(["scan", str(root)])
    assert "skipped: build (skipped by default (build output)" in capsys.readouterr().out
    direct = ScannerAgent().scan(root / "build")  # the advice works
    assert [f.rule_id for f in direct.findings] == ["B301"]


# -- hand-off to the Patch Generator -------------------------------------------------

NUMPY_CODE = "import numpy as np\n\n\ndef read(path):\n    return np.load(path, allow_pickle=True)\n"
TORCH_CODE = "import torch\n\n\ndef read(path):\n    return torch.load(path)\n"
KEY_CODE = "import os\n\napi_key = \"SYNTH_handoff_key_0123456789\"\n"


def test_numpy_fix_that_keeps_np_load_is_accepted(tmp_path):
    finding = scan(tmp_path, NUMPY_CODE).findings[0]
    assert finding.rule_id == "AP302"
    generation, _ = generate(finding, NUMPY_CODE, (
        "@@ -5,1 +5,1 @@\n"
        "-    return np.load(path, allow_pickle=True)\n"
        "+    return np.load(path, allow_pickle=False)\n"
    ))
    assert "allow_pickle=False" in generation.patched_source.reveal_for_verification()


def test_numpy_fix_that_keeps_allow_pickle_is_rejected(tmp_path):
    finding = scan(tmp_path, NUMPY_CODE).findings[0]
    with pytest.raises(UnsafePatchError, match="does not remove"):
        generate(finding, NUMPY_CODE, (
            "@@ -5,1 +5,1 @@\n"
            "-    return np.load(path, allow_pickle=True)\n"
            "+    return np.load(path, mmap_mode=None, allow_pickle=True)\n"
        ))


def test_torch_fix_with_weights_only_is_accepted(tmp_path):
    finding = scan(tmp_path, TORCH_CODE).findings[0]
    assert finding.rule_id == "B614"
    generation, _ = generate(finding, TORCH_CODE, (
        "@@ -5,1 +5,1 @@\n"
        "-    return torch.load(path)\n"
        "+    return torch.load(path, weights_only=True)\n"
    ))
    assert "weights_only=True" in generation.patched_source.reveal_for_verification()


def test_api_key_finding_is_patchable_without_leaking(tmp_path):
    finding = scan(tmp_path, KEY_CODE).findings[0]
    assert finding.rule_id == "AP105"
    context = build_patch_context(finding, KEY_CODE)
    assert context.fallback_redaction is False
    generation, sdk = generate(finding, KEY_CODE, (
        "@@ -3,1 +3,1 @@\n"
        f"-api_key = {R}\n"
        "+api_key = os.environ[\"API_KEY\"]\n"
    ))
    assert "SYNTH_handoff_key" not in sdk.sent()
    assert "SYNTH_handoff_key" not in generation.patched_source.reveal_for_verification()
