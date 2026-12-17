"""Day 14 - Run with:  python -m pytest -q   (from the project root)"""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ["LLM_PROVIDER"] = "mock"

from privacy_engine.redactor import redact
from privacy_engine.vault import TokenVault
from pipeline import run_pipeline


def make_vault(tmp_path):
    return TokenVault(tmp_path / "v.db")


def test_saudi_entities_are_tokenized(tmp_path):
    v = make_vault(tmp_path)
    s = v.new_session()
    line = "user=sara.alqahtani src=10.1.2.3 phone=+966501234567 national_id=1098765432 mail sara@company.sa"
    red, finds = redact(line, s, v)
    for secret in ["sara.alqahtani", "10.1.2.3", "+966501234567", "1098765432", "sara@company.sa"]:
        assert secret not in red, secret
    assert {f["entity"] for f in finds} >= {"USERNAME", "IP_ADDRESS", "SA_PHONE", "SA_NATIONAL_ID", "EMAIL_ADDRESS"}


def test_same_value_same_token_and_roundtrip(tmp_path):
    v = make_vault(tmp_path)
    s = v.new_session()
    red1, _ = redact("from 10.9.9.9", s, v)
    red2, _ = redact("again 10.9.9.9", s, v)
    assert red1.split()[-1] == red2.split()[-1]
    restored, unknown = v.restore_data(s, red1)
    assert restored == "from 10.9.9.9" and unknown == []


def test_hallucinated_token_is_flagged(tmp_path):
    v = make_vault(tmp_path)
    s = v.new_session()
    _, unknown = v.restore_data(s, "attacker [IP_TOKEN_999]")
    assert unknown == ["[IP_TOKEN_999]"]


def test_no_pii_line():
    out = run_pipeline(["2026-12-01T10:00:00Z kernel: disk check ok"])
    assert out["metrics"]["pii_total"] == 0


def test_full_pipeline_no_residual_pii():
    from mock_data.generate_logs import generate
    out = run_pipeline(generate(150))
    assert out["metrics"]["residual_pii"] == 0
    assert out["analysis_restored"]["findings"]
