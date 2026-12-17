"""Day 3 - Detect PII with Presidio + custom Saudi recognizers, replace with reversible tokens."""
from collections import Counter
from functools import lru_cache

from presidio_analyzer import AnalyzerEngine
from presidio_analyzer.nlp_engine import NlpEngineProvider

from .recognizers import CUSTOM_RECOGNIZERS
from .vault import TokenVault

import os

ENTITIES = ["IP_ADDRESS", "EMAIL_ADDRESS", "SA_PHONE", "SA_NATIONAL_ID", "USERNAME"]
# spaCy's PERSON detector is noisy on machine logs (it swallows "user=x src=..." chunks).
# Turn it on only for free-text fields:  COMPLYLOG_DETECT_PERSON=1
if os.getenv("COMPLYLOG_DETECT_PERSON") == "1":
    ENTITIES.append("PERSON")
SCORE_THRESHOLD = 0.5


@lru_cache(maxsize=1)
def get_analyzer():
    # en_core_web_sm is small and fast; swap for en_core_web_lg for better PERSON detection
    provider = NlpEngineProvider(nlp_configuration={
        "nlp_engine_name": "spacy",
        "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}],
        "ner_model_configuration": {"labels_to_ignore": ["CARDINAL", "ORDINAL", "DATE", "TIME",
                                                         "QUANTITY", "MONEY", "PERCENT", "PRODUCT"]},
    })
    analyzer = AnalyzerEngine(nlp_engine=provider.create_engine(), supported_languages=["en"])
    for rec in CUSTOM_RECOGNIZERS:
        analyzer.registry.add_recognizer(rec)
    return analyzer


def detect(text):
    results = get_analyzer().analyze(text=text, entities=ENTITIES, language="en",
                                     score_threshold=SCORE_THRESHOLD)
    # Remove overlaps: keep the higher score, then the longer span
    results.sort(key=lambda r: (-r.score, -(r.end - r.start)))
    kept = []
    for r in results:
        if all(r.end <= k.start or r.start >= k.end for k in kept):
            kept.append(r)
    return sorted(kept, key=lambda r: r.start)


def redact(text, session_id, vault: TokenVault):
    """Return (redacted_text, findings). findings = list of dicts for the UI/metrics."""
    findings = detect(text)
    out, last = [], 0
    details = []
    for r in findings:
        original = text[r.start:r.end]
        token = vault.tokenize(session_id, r.entity_type, original)
        out.append(text[last:r.start])
        out.append(token)
        last = r.end
        details.append({"entity": r.entity_type, "start": r.start, "end": r.end,
                        "score": round(r.score, 2), "token": token})
    out.append(text[last:])
    return "".join(out), details


def count_entities(all_findings):
    return dict(Counter(f["entity"] for f in all_findings))
