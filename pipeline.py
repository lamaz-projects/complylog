"""Day 6 - The core pipeline: raw logs -> redact -> LLM -> restore -> PDPL report.

Try it from the command line:  python pipeline.py mock_data/sample_logs.txt
"""
import json
import sys

from compliance.pdpl import build_report
from llm_engine.analyzer import analyze
from privacy_engine.redactor import count_entities, detect, redact
from privacy_engine.vault import TokenVault

vault = TokenVault()


def run_pipeline(raw_logs):
    raw_logs = [ln.strip() for ln in raw_logs if ln and ln.strip()]
    if not raw_logs:
        raise ValueError("No log lines provided")
    session_id = vault.new_session()

    # 1. Redact
    redacted, all_findings, per_line = [], [], []
    for ln in raw_logs:
        red, f = redact(ln, session_id, vault)
        redacted.append(red)
        all_findings.extend(f)
        per_line.append(f)

    # 2. Safety net: scan the outbound text again. Tokens must not look like PII.
    outbound = "\n".join(redacted)
    residual = [r for r in detect(outbound) if "_TOKEN_" not in outbound[max(0, r.start-20):r.end+5]]

    # 3. LLM analysis on redacted text only
    llm = analyze(redacted)

    # 4. Restore locally
    result_json = json.dumps(llm["result"], ensure_ascii=False)
    restored_json, unknown = vault.restore_data(session_id, result_json)

    counts = count_entities(all_findings)
    return {
        "session_id": session_id,
        "raw_logs": raw_logs,
        "redacted_logs": redacted,
        "line_findings": per_line,
        "analysis_tokenized": llm["result"],
        "analysis_restored": json.loads(restored_json),
        "provider": llm["provider"],
        "metrics": {"lines": len(raw_logs), "pii_total": len(all_findings),
                    "by_entity": counts, "residual_pii": len(residual), "unknown_tokens": unknown},
        "pdpl": build_report(counts, len(residual), unknown, llm["provider"]),
    }


if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 else "mock_data/sample_logs.txt"
    out = run_pipeline(open(path, encoding="utf-8").read().splitlines())
    print(json.dumps({k: out[k] for k in ("session_id", "provider", "metrics", "pdpl")}, indent=2))
    print("\nFirst redacted line:", out["redacted_logs"][0])
    print("Findings:", [f["title"] for f in out["analysis_restored"]["findings"]])
