import importlib.util
import os
from pathlib import Path

import pytest


def _load_redaction():
    target = Path(
        os.environ.get(
            "OPENMINION_REDACTION_PATH",
            "/tmp/cortensor_ref/openminion/src/openminion/base/redaction.py",
        )
    )
    if not target.is_file():
        pytest.skip(f"Upstream redaction.py not found at {target}; set OPENMINION_REDACTION_PATH to run")
    spec = importlib.util.spec_from_file_location("openminion_redaction", target)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_json_api_key_redacted():
    mod = _load_redaction()
    out, count = mod.redact_sensitive_text('{"api_key": "super_secret_12345"}')
    assert "super_secret_12345" not in out
    assert count >= 1


def test_json_github_token_redacted():
    mod = _load_redaction()
    tok = "_".join(["ghp", "1234567890abcdef" * 2 + "1234"])
    out, count = mod.redact_sensitive_text(f'{{"token":"{tok}"}}')
    assert tok not in out
    assert count >= 1


def test_plain_github_and_hf_tokens_redacted():
    mod = _load_redaction()
    gh = "_".join(["ghp", "1234567890abcdef" * 2 + "1234"])
    hf = "hf_abcdefghijklmnopqrstuvwxyz123456"
    out, count = mod.redact_sensitive_text(f"leaked {gh} and {hf}")
    assert gh not in out
    assert hf not in out
    assert count >= 2


def test_base64_bearer_token_fully_redacted():
    mod = _load_redaction()
    out, count = mod.redact_sensitive_text("Authorization: Bearer abcdefghij12345+/==")
    assert "+/==" not in out
    assert "abcdefghij12345" not in out
    assert count >= 1
