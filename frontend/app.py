"""Days 10-13 - Streamlit dashboard.

Run (with the backend already running):  streamlit run frontend/app.py
"""
import html
import os
import re
from pathlib import Path

import httpx
import pandas as pd
import streamlit as st

API = os.getenv("COMPLYLOG_API", "http://localhost:8000")
SAMPLE = Path(__file__).resolve().parent.parent / "mock_data" / "sample_logs.txt"
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
SEV_COLOR = {"critical": "#ff4b4b", "high": "#ff8c00", "medium": "#f5c518", "low": "#4caf50"}

st.set_page_config(page_title="ComplyLog", layout="wide")
st.title("ComplyLog")
st.caption("AI-powered SIEM privacy dashboard · PII is tokenized before any LLM call")

# ---------- Sidebar: input ----------
with st.sidebar:
    st.header("Log ingestion")
    up = st.file_uploader("Upload a log file (.txt / .log)", type=["txt", "log"])
    pasted = st.text_area("…or paste log lines", height=150)
    use_sample = st.checkbox("Use sample logs", value=not (up or pasted))
    run = st.button("Analyze", type="primary", use_container_width=True)
    restore = st.toggle("Restore original PII (local view only)", value=False)

if run:
    if up:
        lines = up.read().decode("utf-8", errors="replace").splitlines()
    elif pasted.strip():
        lines = pasted.splitlines()
    elif use_sample and SAMPLE.exists():
        lines = SAMPLE.read_text(encoding="utf-8").splitlines()
    else:
        st.error("No logs. Run `python mock_data/generate_logs.py` first or paste some lines.")
        st.stop()
    with st.spinner("Redacting → analyzing → restoring…"):
        try:
            r = httpx.post(f"{API}/api/logs/analyze", json={"logs": lines}, timeout=180)
            r.raise_for_status()
            st.session_state["result"] = r.json()
        except httpx.HTTPStatusError as e:
            st.error(f"API error {e.response.status_code}: {e.response.text[:300]}")
        except httpx.RequestError:
            st.error(f"Cannot reach the backend at {API}. Is uvicorn running?")

res = st.session_state.get("result")
if not res:
    st.info("Upload, paste or use sample logs, then press **Analyze**.")
    st.stop()

m = res["metrics"]
c1, c2, c3, c4 = st.columns(4)
c1.metric("Log lines", m["lines"])
c2.metric("PII values tokenized", m["pii_total"])
c3.metric("PII in outbound prompt", m["residual_pii"])
c4.metric("PDPL safeguards", res["pdpl"]["safeguards_passed"])

tab1, tab2, tab3 = st.tabs(["Threat feed", "Privacy & PDPL", "Raw data"])

# ---------- Threat feed ----------
with tab1:
    analysis = res["analysis_restored"] if restore else res["analysis_tokenized"]
    if restore:
        st.warning("Showing restored identifiers. These never left this machine.")
    st.write(analysis.get("summary", ""))
    findings = sorted(analysis.get("findings", []), key=lambda f: SEV_ORDER.get(f.get("severity"), 9))

    if findings:
        df = pd.DataFrame(findings)
        left, right = st.columns(2)
        left.subheader("Findings by severity")
        left.bar_chart(df["severity"].value_counts())
        right.subheader("MITRE ATT&CK tactics")
        right.bar_chart(df["mitre_tactic"].value_counts())

    # Activity over time from the log timestamps
    ts = [re.match(r"(\d{4}-\d{2}-\d{2}T\d{2})", ln) for ln in res["raw_logs"]]
    hours = pd.Series([t.group(1) for t in ts if t])
    if not hours.empty:
        st.subheader("Log volume per hour")
        st.line_chart(hours.value_counts().sort_index())

    for f in findings:
        color = SEV_COLOR.get(f.get("severity"), "#888")
        with st.expander(f"{f.get('severity','?').upper()} · {f.get('title')}  —  {f.get('mitre_technique','')}"):
            st.markdown(f"<span style='color:{color}'>■</span> **Tactic:** {f.get('mitre_tactic')}",
                        unsafe_allow_html=True)
            st.write("**Entities:**", ", ".join(f.get("entities", [])) or "—")
            st.write("**Evidence:**", f.get("evidence"))
            st.write("**Recommendation:**", f.get("recommendation"))

# ---------- Privacy & PDPL ----------
with tab2:
    st.subheader("What left the machine")
    st.caption("Left: raw log (stays local). Right: exactly what was sent to the LLM.")
    n = st.slider("Lines to show", 5, min(100, m["lines"]), min(15, m["lines"]))

    def highlight_raw(line, finds):
        out, last = [], 0
        for f in finds:
            out.append(html.escape(line[last:f["start"]]))
            out.append(f"<mark style='background:#ff8c00;color:black'>{html.escape(line[f['start']:f['end']])}</mark>")
            last = f["end"]
        out.append(html.escape(line[last:]))
        return "".join(out)

    def highlight_tokens(line):
        return re.sub(r"(\[[A-Z_]+_TOKEN_\d+\])",
                      r"<mark style='background:#2ecc71;color:black'>\1</mark>", html.escape(line))

    a, b = st.columns(2)
    a.markdown("**Raw log (local)**")
    b.markdown("**LLM prompt (redacted)**")
    for raw, red, finds in list(zip(res["raw_logs"], res["redacted_logs"], res["line_findings"]))[:n]:
        a.markdown(f"<code style='font-size:12px'>{highlight_raw(raw, finds)}</code>", unsafe_allow_html=True)
        b.markdown(f"<code style='font-size:12px'>{highlight_tokens(red)}</code>", unsafe_allow_html=True)

    st.subheader("PII tokenized by type")
    if m["by_entity"]:
        st.bar_chart(pd.Series(m["by_entity"]))

    st.subheader("PDPL safeguard checks")
    icon = {"pass": "✅", "warn": "⚠️", "fail": "❌"}
    for c in res["pdpl"]["checks"]:
        st.markdown(f"{icon[c['status']]} **{c['article']}** — {c['requirement']}  \n"
                    f"*Check:* {c['check']}  \n*Evidence:* {c['evidence']}")
    st.caption(res["pdpl"]["disclaimer"])

    if st.button("Purge this session's token vault"):
        r = httpx.delete(f"{API}/api/sessions/{res['session_id']}")
        st.success(f"Deleted {r.json()['deleted_mappings']} mappings. Restoration is no longer possible.")

# ---------- Raw ----------
with tab3:
    st.json({k: res[k] for k in ("session_id", "provider", "metrics", "pdpl")})
