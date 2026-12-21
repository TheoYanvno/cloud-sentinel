"""Keeps every scan in a SQLite file, so you can see when a finding first appeared, that it's still there, and
when it was resolved (it stopped appearing). A finding is the same finding from scan to scan when its rule and
resource are the same."""
from __future__ import annotations

import csv
import io
import json
import sqlite3
from datetime import datetime, timezone

from .rules import Finding

SCHEMA = [
    "CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY, at TEXT NOT NULL, account TEXT NOT NULL, total INTEGER NOT NULL)",
    """CREATE TABLE IF NOT EXISTS findings (rule TEXT NOT NULL, resource TEXT NOT NULL, title TEXT, service TEXT, severity TEXT, region TEXT,
        evidence TEXT, why TEXT, fix TEXT, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, resolved_at TEXT, PRIMARY KEY (rule, resource))""",
]


class Store:
    def __init__(self, path: str = "cloudsentinel.db"):
        self.db = sqlite3.connect(path)
        self.db.row_factory = sqlite3.Row
        for s in SCHEMA:
            self.db.execute(s)

    def record(self, findings: list[Finding], account: str, at: str | None = None) -> dict:
        """Saves a scan: new findings are opened, ones seen again are updated, ones gone are marked resolved."""
        at = at or datetime.now(timezone.utc).isoformat(timespec="seconds")
        seen = {(f.rule, f.resource) for f in findings}
        opened = 0
        with self.db:
            for f in findings:
                row = self.db.execute("SELECT resolved_at FROM findings WHERE rule = ? AND resource = ?", (f.rule, f.resource)).fetchone()
                if row is None:
                    opened += 1
                    self.db.execute("INSERT INTO findings VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)",
                                    (f.rule, f.resource, f.title, f.service, f.severity, f.region, f.evidence, f.why, f.fix, at, at))
                else:
                    if row["resolved_at"]:
                        opened += 1  # it came back
                    self.db.execute("UPDATE findings SET last_seen = ?, resolved_at = NULL, evidence = ?, severity = ? WHERE rule = ? AND resource = ?",
                                    (at, f.evidence, f.severity, f.rule, f.resource))
            resolved = 0
            for row in self.db.execute("SELECT rule, resource FROM findings WHERE resolved_at IS NULL").fetchall():
                if (row["rule"], row["resource"]) not in seen:
                    resolved += 1
                    self.db.execute("UPDATE findings SET resolved_at = ? WHERE rule = ? AND resource = ?", (at, row["rule"], row["resource"]))
            self.db.execute("INSERT INTO scans (at, account, total) VALUES (?, ?, ?)", (at, account, len(findings)))
        return {"at": at, "open": len(findings), "new": opened, "resolved": resolved}

    def findings(self, include_resolved: bool = True) -> list[dict]:
        sql = "SELECT * FROM findings" + ("" if include_resolved else " WHERE resolved_at IS NULL") + " ORDER BY resolved_at IS NOT NULL, CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, rule, resource"
        return [dict(r) for r in self.db.execute(sql)]

    def scans(self) -> list[dict]:
        return [dict(r) for r in self.db.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 100")]

    def export(self, fmt: str) -> str:
        rows = self.findings()
        if fmt == "json":
            return json.dumps({"scans": self.scans(), "findings": rows}, indent=2)
        buf = io.StringIO()
        w = csv.DictWriter(buf, fieldnames=list(rows[0].keys()) if rows else ["rule"])
        w.writeheader()
        w.writerows(rows)
        return buf.getvalue()
