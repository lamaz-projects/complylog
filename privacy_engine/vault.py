"""Day 4 - Local token vault. Maps reversible tokens back to the original values.

The vault is a local SQLite file. It never leaves the machine; only tokens go to the LLM.
"""
import re
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent.parent / "data" / "vault.db"
TOKEN_RE = re.compile(r"\[([A-Z_]+)_TOKEN_(\d{3,})\]")

# Short, readable token prefixes for each entity type
PREFIX = {
    "IP_ADDRESS": "IP", "EMAIL_ADDRESS": "EMAIL", "SA_PHONE": "SA_PHONE",
    "SA_NATIONAL_ID": "NATIONAL_ID", "USERNAME": "USER", "PERSON": "PERSON",
}


class TokenVault:
    def __init__(self, db_path=DB_PATH):
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self.conn.execute("""CREATE TABLE IF NOT EXISTS tokens (
            session_id TEXT, token TEXT, entity_type TEXT, original TEXT, created_at TEXT,
            PRIMARY KEY (session_id, token))""")
        self.conn.commit()

    @staticmethod
    def new_session():
        return uuid.uuid4().hex[:12]

    def tokenize(self, session_id, entity_type, original):
        """Same value in the same session always gets the same token."""
        row = self.conn.execute(
            "SELECT token FROM tokens WHERE session_id=? AND original=? AND entity_type=?",
            (session_id, original, entity_type)).fetchone()
        if row:
            return row[0]
        prefix = PREFIX.get(entity_type, entity_type)
        count = self.conn.execute(
            "SELECT COUNT(*) FROM tokens WHERE session_id=? AND entity_type=?",
            (session_id, entity_type)).fetchone()[0]
        token = f"[{prefix}_TOKEN_{count + 1:03d}]"
        self.conn.execute("INSERT INTO tokens VALUES (?,?,?,?,?)",
                          (session_id, token, entity_type, original, datetime.now(timezone.utc).isoformat()))
        self.conn.commit()
        return token

    def mapping(self, session_id):
        rows = self.conn.execute("SELECT token, original FROM tokens WHERE session_id=?", (session_id,))
        return dict(rows.fetchall())

    def restore_data(self, session_id, text):
        """Swap tokens back to original values. Returns (restored_text, unknown_tokens)."""
        mapping = self.mapping(session_id)
        unknown = []

        def swap(m):
            tok = m.group(0)
            if tok in mapping:
                return mapping[tok]
            unknown.append(tok)  # LLM invented or changed a token
            return tok

        return TOKEN_RE.sub(swap, text), sorted(set(unknown))

    def purge(self, session_id):
        """Delete a session's mappings (retention control)."""
        cur = self.conn.execute("DELETE FROM tokens WHERE session_id=?", (session_id,))
        self.conn.commit()
        return cur.rowcount
