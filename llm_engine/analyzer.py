"""Day 5 - Send redacted logs to the LLM and get structured JSON back.

Set LLM_PROVIDER=anthropic | openai | mock (default: mock if no API key found).
Mock mode uses simple rules so you can build and demo without paying for API calls.
"""
import json
import os
import re
from collections import Counter, defaultdict

from .prompts import SYSTEM_PROMPT, build_user_prompt

TOKEN_RE = re.compile(r"\[[A-Z_]+_TOKEN_\d{3,}\]")


def _provider():
    p = os.getenv("LLM_PROVIDER")
    if p:
        return p.lower()
    if os.getenv("ANTHROPIC_API_KEY"):
        return "anthropic"
    if os.getenv("OPENAI_API_KEY"):
        return "openai"
    return "mock"


def _parse_json(text):
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        m = re.search(r"\{.*\}", text, re.S)  # strip ```json fences or stray text
        if m:
            return json.loads(m.group(0))
        raise


def analyze(redacted_logs):
    provider = _provider()
    user_prompt = build_user_prompt(redacted_logs)

    if provider == "anthropic":
        import anthropic
        client = anthropic.Anthropic()
        msg = client.messages.create(
            model=os.getenv("LLM_MODEL", "claude-sonnet-5-5"),
            max_tokens=4000, system=SYSTEM_PROMPT,
            messages=[{"role": "user", "content": user_prompt}])
        raw = msg.content[0].text
    elif provider == "openai":
        from openai import OpenAI
        client = OpenAI()
        resp = client.chat.completions.create(
            model=os.getenv("LLM_MODEL", "gpt-4o"),
            response_format={"type": "json_object"},
            messages=[{"role": "system", "content": SYSTEM_PROMPT},
                      {"role": "user", "content": user_prompt}])
        raw = resp.choices[0].message.content
    else:
        raw = json.dumps(_mock_analyze(redacted_logs))

    return {"provider": provider, "prompt_sent": user_prompt, "raw": raw, "result": _parse_json(raw)}


def _mock_analyze(lines):
    """Rule-based stand-in for the LLM. Same output shape."""
    findings = []
    failed = defaultdict(list)
    for ln in lines:
        if "Failed password" in ln:
            failed[re.search(r"from (\S+)", ln).group(1)].append(ln)
    for src, hits in failed.items():
        if len(hits) >= 5:
            findings.append({
                "title": "SSH brute force", "severity": "high",
                "mitre_tactic": "Credential Access", "mitre_technique": "T1110 Brute Force",
                "entities": sorted(set(TOKEN_RE.findall(" ".join(hits)))),
                "evidence": f"{len(hits)} failed logins from {src}",
                "first_seen": hits[0].split()[0],
                "recommendation": "Block the source, reset the targeted account, check the later successful login."})

    smb = Counter(re.search(r"src=(\S+)", ln).group(1) for ln in lines if "proto=SMB" in ln)
    for src, n in smb.items():
        if n >= 4:
            findings.append({
                "title": "Possible lateral movement over SMB", "severity": "high",
                "mitre_tactic": "Lateral Movement", "mitre_technique": "T1021.002 SMB/Windows Admin Shares",
                "entities": [src], "evidence": f"{n} network logons from one source",
                "first_seen": None, "recommendation": "Isolate the source host and review the account used."})

    for ln in lines:
        if "bytes_out=" in ln and int(re.search(r"bytes_out=(\d+)", ln).group(1)) > 500_000_000:
            findings.append({
                "title": "Large outbound upload", "severity": "critical",
                "mitre_tactic": "Exfiltration", "mitre_technique": "T1048 Exfiltration Over Alternative Protocol",
                "entities": sorted(set(TOKEN_RE.findall(ln))), "evidence": ln[:160],
                "first_seen": ln.split()[0], "recommendation": "Confirm with data owner; block destination if unknown."})
        if "COMMAND=/bin/bash" in ln:
            findings.append({
                "title": "Root shell via sudo", "severity": "medium",
                "mitre_tactic": "Privilege Escalation", "mitre_technique": "T1548.003 Sudo",
                "entities": sorted(set(TOKEN_RE.findall(ln))), "evidence": ln[:160],
                "first_seen": ln.split()[0], "recommendation": "Verify the change ticket for this sudo session."})

    return {"summary": f"Mock analysis of {len(lines)} lines found {len(findings)} suspicious patterns.",
            "findings": findings}
