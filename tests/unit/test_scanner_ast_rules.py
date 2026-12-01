"""AutoPatch's own AST rules for gaps Bandit does not cover (parse only)."""

from __future__ import annotations

import pytest

from autopatch.common.source import parse_source
from autopatch.scanner.ast_rules import BANDIT_PASSWORD_NAME, looks_like_secret_value, run_ast_rules
from autopatch.scanner.rule_mapping import AST_RULES, AUTOPATCH_AST, SUPPORTED_RULES, RuleKind, classify_rule

GH_TOKEN = "ghp" + "_" + "T" * 36


def hits(code: str, **kwargs) -> list[tuple[str, int]]:
    return [(h.rule_id, h.line) for h in run_ast_rules(parse_source(code), **kwargs)]


# -- deserialization ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        ("import yaml\nyaml.unsafe_load(s)\n", [("AP301", 2)]),
        ("import yaml\nyaml.unsafe_load_all(s)\n", [("AP301", 2)]),
        ("import yaml\nyaml.load_all(s, Loader=yaml.Loader)\n", [("AP301", 2)]),
        ("import yaml\nyaml.load_all(s, yaml.UnsafeLoader)\n", [("AP301", 2)]),
        ("import yaml\nyaml.load_all(s)\n", [("AP301", 2)]),
        ("from yaml import unsafe_load as ul\nul(s)\n", [("AP301", 2)]),
        ("import numpy as np\nnp.load(p, allow_pickle=True)\n", [("AP302", 2)]),
        ("import numpy\nnumpy.load(p, None, True)\n", [("AP302", 2)]),
        ("from numpy import load\nload(p, allow_pickle=True)\n", [("AP302", 2)]),
        ("import joblib\njoblib.load(p)\n", [("AP303", 2)]),
        ("from joblib import load as jl\nmodel = jl(p)\n", [("AP303", 2)]),
    ],
)
def test_unsafe_loaders_are_found(code, expected):
    assert hits(code) == expected


@pytest.mark.parametrize(
    "code",
    [
        "import yaml\nyaml.load_all(s, Loader=yaml.SafeLoader)\n",
        "import yaml\nyaml.load_all(s, Loader=yaml.CSafeLoader)\n",
        "import yaml\nyaml.safe_load(s)\n",
        "import numpy as np\nnp.load(p)\n",
        "import numpy as np\nnp.load(p, allow_pickle=False)\n",
        "import json\njson.load(f)\n",
        "def load(p):\n    return p\nload(1)\n",  # a local function named load
        "obj.load(p)\n",  # unknown receiver
    ],
)
def test_safe_calls_are_not_flagged(code):
    assert hits(code) == []


# -- credentials ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        ('api_key = "SYNTH_key_0123456789"\n', [("AP105", 1)]),
        ('private_key = "SYNTH_pk_01234567"\n', [("AP105", 1)]),
        ('cfg.service_credentials = "SYNTH_cs_01234567"\n', [("AP105", 1)]),
        ('settings["signing_key"] = "SYNTH_sk_01234567"\n', [("AP105", 1)]),
        ('connect(access_key="SYNTH_ak_01234567")\n', [("AP105", 1)]),
        ('def f(api_key="SYNTH_df_01234567"):\n    pass\n', [("AP105", 1)]),
        ('CONFIG = {"apiKey": "SYNTH_dk_01234567"}\n', [("AP105", 1)]),
        ('authorization = "Bearer SYNTH_br_01234567"\n', [("AP105", 1)]),
        (f'GH = "{GH_TOKEN}"\n', [("AP106", 1)]),
        (f'print("{GH_TOKEN}")\n', [("AP106", 1)]),
        (f'api_key = "{GH_TOKEN}"\n', [("AP105", 1)]),  # one finding per literal
    ],
)
def test_hardcoded_secrets_are_found(code, expected):
    assert hits(code) == expected


@pytest.mark.parametrize(
    "code",
    [
        'password = "SYNTH_pw_01234567"\n',  # Bandit B105 covers this name
        'db_token = "SYNTH_tk_01234567"\n',  # Bandit B105 covers this name
        'api_key_name = "API_KEY"\n',  # describes a secret, does not hold one
        'api_key_url = "https://example.invalid/keys"\n',
        'auth = "basic"\n',  # too short to be a secret
        'api_key = "********"\n',  # masked placeholder
        'api_key = os.environ["API_KEY"]\n',  # not a literal
        'api_key = f"{prefix}-key"\n',
        'cache_key = "users_by_id_v2"\n',  # weak name only
        'api_key = "an example key"\n',  # contains spaces
    ],
)
def test_non_secrets_are_not_flagged(code):
    assert hits(code) == []


@pytest.mark.parametrize("name", ["password", "db_password", "token", "user_pwd", "secret", "my_secrete_x", "client_secret"])
def test_bandit_password_names_are_left_to_bandit(name):
    assert BANDIT_PASSWORD_NAME.search(name)


@pytest.mark.parametrize(("value", "secret"), [("SYNTH-01234567", True), ("short", False), ("x" * 20, False),
                                               ("https://a.invalid/x", False), ("Bearer abcdefgh12", True)])
def test_looks_like_secret_value(value, secret):
    assert looks_like_secret_value(value) is secret


# -- nosec, robustness ------------------------------------------------------------


@pytest.mark.parametrize(
    ("suffix", "reported"),
    [("  # nosec", False), ("  # nosec AP303", False), ("  #nosec: B301, AP303", False),
     ("  # nosec B301", True), ("", True)],
)  # fmt: skip
def test_nosec_is_honoured_like_bandit(suffix, reported):
    code = f"import joblib\njoblib.load(p){suffix}\n"
    assert bool(hits(code)) is reported
    assert hits(code, ignore_nosec=True) == [("AP303", 2)]


def test_unparseable_source_has_no_hits():
    assert hits('import joblib\njoblib.load(p\napi_key = "SYNTH_0123456789"\n') == []


def test_hit_metadata():
    (hit,) = run_ast_rules(parse_source('import numpy\nx = numpy.load(\n    p, allow_pickle=True)\n'))
    assert (hit.line, hit.end_line, hit.cwe_id, hit.severity) == (2, 3, 502, "MEDIUM")


# -- rule table --------------------------------------------------------------------


def test_ast_rule_ids_never_clash_with_bandit():
    assert all(rule_id.startswith("AP") for rule_id in AST_RULES)
    assert not set(AST_RULES) & set(SUPPORTED_RULES)
    assert all(spec.engine == AUTOPATCH_AST for spec in AST_RULES.values())
    assert all(classify_rule(rule_id) is RuleKind.SUPPORTED for rule_id in AST_RULES)
