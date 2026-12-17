# ComplyLog — AI-Powered SIEM Privacy Dashboard

![ComplyLog dashboard](dashboard.JPG)

Security teams want LLMs to read their logs, but logs are full of personal data (IPs, usernames,
emails, Saudi phone numbers, National IDs). ComplyLog tokenizes that data **before** the LLM call,
keeps the token map in a local vault, restores the real values only on the analyst's screen,
and reports which privacy safeguards ran, mapped to Saudi PDPL articles.

```
raw logs ──► Redactor (Presidio + Saudi regex) ──► LLM (sees tokens only) ──► Restorer (local vault) ──► Dashboard
                    │                                                              ▲
                    └──────────── token map in local SQLite (data/vault.db) ───────┘
```

## Quick start

```bash
python -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m spacy download en_core_web_sm

python mock_data/generate_logs.py     # makes mock_data/sample_logs.txt
python -m pytest -q                   # 5 tests should pass
python pipeline.py                    # runs the whole pipeline in the terminal

# Terminal 1
uvicorn backend.main:app --reload --port 8000
# Terminal 2
streamlit run frontend/app.py
```

With no API key the project runs in **mock mode** (rule-based analysis, same JSON shape), so you can
build everything for free. To use a real model, copy `.env.example` to `.env`, fill in a key, and
export it (or `pip install python-dotenv` and load it).

## Project layout

| Folder / file | Day | What it does |
|---|---|---|
| `mock_data/generate_logs.py` | 2 | Fake SIEM logs with fake Saudi PII + brute force, lateral movement, exfiltration, sudo |
| `privacy_engine/recognizers.py` | 3 | Saudi National ID, +966 phone, `user=` username recognizers |
| `privacy_engine/redactor.py` | 3 | Presidio detection, overlap handling, token replacement |
| `privacy_engine/vault.py` | 4 | SQLite token vault, `restore_data()`, hallucinated-token detection, purge |
| `llm_engine/prompts.py` | 5 | SOC-analyst system prompt with strict token rules + JSON schema |
| `llm_engine/analyzer.py` | 5 | Anthropic / OpenAI / mock providers |
| `pipeline.py` | 6 | Redact → second-scan → LLM → restore → PDPL report |
| `backend/main.py` | 7, 9 | FastAPI: `POST /api/logs/analyze`, `DELETE /api/sessions/{id}`, `GET /api/audit` |
| `compliance/pdpl.py` | 8 | Safeguard checks mapped to PDPL Art. 11, 19, 29 |
| `frontend/app.py` | 10–13 | Streamlit dashboard: threat feed, charts, raw-vs-redacted view, PDPL tab |
| `tests/test_core.py` | 14 | Core tests |

## Why this matters for PDPL

- **Art. 11 — minimum necessary:** the LLM gets the event pattern, not the identities.
- **Art. 19 — security measures:** the token map never leaves the machine; sessions can be purged.
- **Art. 29 — transfer outside the Kingdom:** most LLM APIs are hosted abroad. A second scan
  confirms the outbound prompt contains no detected personal data.

> This tool reports technical safeguards. It does not certify legal compliance. Check article wording
> against the official SDAIA text.

## Known limits (good to mention in interviews)

- Regex detectors miss formats they don't know; the second scan only catches what the detectors know.
- The vault stores originals in plain SQLite. Next step: encrypt with `cryptography.fernet` and a key from an env var.
- Tokens still reveal structure (e.g. one IP hitting many hosts). That is the point of the analysis, but say it.
- spaCy PERSON detection is off by default because it mangles machine logs; enable with `COMPLYLOG_DETECT_PERSON=1`.
