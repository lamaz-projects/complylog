"""Day 8 - Map redaction metrics to Saudi PDPL safeguards.

Article numbers refer to the Personal Data Protection Law (Royal Decree M/19, amended M/148).
Verify wording against the official SDAIA text before presenting this to anyone.
This report shows which TECHNICAL SAFEGUARDS ran. It is not a legal compliance certificate.
"""
from datetime import datetime, timezone

ARTICLES = {
    "Art. 11": "Collection limited to the minimum necessary for the purpose",
    "Art. 19": "Controller takes organizational, administrative and technical measures to protect data",
    "Art. 29": "Transfer outside the Kingdom: limited to the minimum necessary, with safeguards",
}


def build_report(entity_counts, residual_pii, unknown_tokens, provider, vault_local=True):
    total = sum(entity_counts.values())
    checks = [
        {
            "article": "Art. 11", "requirement": ARTICLES["Art. 11"],
            "check": "PII detected and replaced with tokens before analysis",
            "status": "pass" if total > 0 or residual_pii == 0 else "warn",
            "evidence": f"{total} values tokenized: {entity_counts}",
        },
        {
            "article": "Art. 19", "requirement": ARTICLES["Art. 19"],
            "check": "Token map kept in a local vault; LLM output tokens validated",
            "status": "pass" if vault_local and not unknown_tokens else "warn",
            "evidence": ("Local SQLite vault; " +
                         (f"{len(unknown_tokens)} unknown tokens in LLM output: {unknown_tokens}"
                          if unknown_tokens else "all LLM tokens matched the vault")),
        },
        {
            "article": "Art. 29", "requirement": ARTICLES["Art. 29"],
            "check": "Second scan of the outbound prompt finds no personal data",
            "status": "pass" if residual_pii == 0 else "fail",
            "evidence": f"{residual_pii} PII items found in the payload sent to '{provider}'",
        },
    ]
    passed = sum(c["status"] == "pass" for c in checks)
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "safeguards_passed": f"{passed}/{len(checks)}",
        "checks": checks,
        "disclaimer": "Technical safeguard report only; not a legal determination of PDPL compliance.",
    }
