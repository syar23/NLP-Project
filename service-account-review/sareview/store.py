"""SQLite persistence: review runs, account snapshots, findings and attestations.

Keeping history is what makes the review *periodic*: each run is compared with
the previous one (new / removed accounts), and owner attestations ("I still
need this account") are tracked so expired ones resurface every cycle.
"""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from .models import Attestation, ReviewResult, parse_dt

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at    TEXT NOT NULL,
    account_count INTEGER NOT NULL,
    finding_count INTEGER NOT NULL,
    max_severity  TEXT,
    source_errors TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS account_snapshots (
    run_id      INTEGER NOT NULL REFERENCES runs(id),
    account_key TEXT NOT NULL,
    data        TEXT NOT NULL,
    PRIMARY KEY (run_id, account_key)
);
CREATE TABLE IF NOT EXISTS findings (
    run_id         INTEGER NOT NULL REFERENCES runs(id),
    rule_id        TEXT NOT NULL,
    severity       TEXT NOT NULL,
    account_key    TEXT NOT NULL,
    account_name   TEXT NOT NULL,
    owner          TEXT,
    message        TEXT NOT NULL,
    recommendation TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS attestations (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    account_key TEXT NOT NULL,
    attested_by TEXT NOT NULL,
    decision    TEXT NOT NULL CHECK (decision IN ('keep', 'revoke', 'modify')),
    note        TEXT NOT NULL DEFAULT '',
    attested_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_attest_key ON attestations(account_key, attested_at);
"""


class Store:
    def __init__(self, path: str | Path):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(path))
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)

    def close(self) -> None:
        self.conn.close()

    # ---------------------------------------------------------------- runs

    def previous_account_keys(self) -> set[str] | None:
        """Account keys seen in the most recent complete run, or None if there is none."""
        row = self.conn.execute("SELECT id FROM runs ORDER BY id DESC LIMIT 1").fetchone()
        if row is None:
            return None
        rows = self.conn.execute("SELECT account_key FROM account_snapshots WHERE run_id = ?", (row["id"],))
        return {r["account_key"] for r in rows}

    def save_run(self, result: ReviewResult) -> int:
        with self.conn:
            cur = self.conn.execute(
                "INSERT INTO runs (started_at, account_count, finding_count, max_severity, source_errors)"
                " VALUES (?, ?, ?, ?, ?)",
                (result.started_at.isoformat(), len(result.accounts), len(result.findings),
                 str(result.max_severity()) if result.findings else None, json.dumps(result.source_errors)),
            )
            run_id = cur.lastrowid
            self.conn.executemany(
                "INSERT INTO account_snapshots (run_id, account_key, data) VALUES (?, ?, ?)",
                [(run_id, a.key, json.dumps(a.to_dict())) for a in result.accounts],
            )
            self.conn.executemany(
                "INSERT INTO findings VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                [(run_id, f.rule_id, str(f.severity), f.account_key, f.account_name, f.owner, f.message,
                  f.recommendation) for f in result.findings],
            )
        result.run_id = run_id
        return run_id

    def list_runs(self, limit: int = 20) -> list[sqlite3.Row]:
        return list(self.conn.execute("SELECT * FROM runs ORDER BY id DESC LIMIT ?", (limit,)))

    def run_findings(self, run_id: int) -> list[sqlite3.Row]:
        return list(self.conn.execute("SELECT * FROM findings WHERE run_id = ?", (run_id,)))

    def known_account(self, account_key: str) -> bool:
        row = self.conn.execute("SELECT 1 FROM account_snapshots WHERE account_key = ? LIMIT 1", (account_key,))
        return row.fetchone() is not None

    # -------------------------------------------------------- attestations

    def add_attestation(self, a: Attestation) -> None:
        with self.conn:
            self.conn.execute(
                "INSERT INTO attestations (account_key, attested_by, decision, note, attested_at)"
                " VALUES (?, ?, ?, ?, ?)",
                (a.account_key, a.attested_by, a.decision, a.note, a.attested_at.isoformat()),
            )

    def latest_attestations(self) -> dict[str, Attestation]:
        rows = self.conn.execute(
            "SELECT * FROM attestations a WHERE id = ("
            "  SELECT id FROM attestations b WHERE b.account_key = a.account_key"
            "  ORDER BY attested_at DESC, id DESC LIMIT 1)"
        )
        return {
            r["account_key"]: Attestation(r["account_key"], r["attested_by"], r["decision"], r["note"],
                                          parse_dt(r["attested_at"]))
            for r in rows
        }

    def attestation_history(self, account_key: str) -> list[Attestation]:
        rows = self.conn.execute(
            "SELECT * FROM attestations WHERE account_key = ? ORDER BY attested_at DESC, id DESC", (account_key,))
        return [Attestation(r["account_key"], r["attested_by"], r["decision"], r["note"],
                            parse_dt(r["attested_at"])) for r in rows]
