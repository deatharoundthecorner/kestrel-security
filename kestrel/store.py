from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone

from .models import Finding, Scan
from .redaction import redact, redact_text

SCAN_STATUSES = {
    "pending", "running", "completed", "partially_completed", "failed", "skipped",
    "unavailable_dependency", "cancelled",
}
TERMINAL_SCAN_STATUSES = SCAN_STATUSES - {"pending", "running"}
FINDING_UPDATE_FIELDS = {
    "host", "port", "url", "title", "severity", "template_id", "cve", "cvss",
    "epss", "in_kev", "confidence", "internet_facing", "auth_required",
    "state_changing", "status", "source", "description", "evidence",
    "remediation", "raw", "score", "poc",
}
FINDING_STATUSES = {"open", "reviewed", "false_positive", "accepted_risk", "fixed"}

SCHEMA = """
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS scans (
  id TEXT PRIMARY KEY, program TEXT, scope_file TEXT, stages TEXT,
  intrusive INTEGER DEFAULT 0, status TEXT DEFAULT 'pending', error TEXT,
  created TEXT, finished TEXT, started TEXT, duration_seconds REAL,
  current_stage TEXT, completed_stages TEXT DEFAULT '[]',
  completed_tasks INTEGER DEFAULT 0, total_tasks INTEGER DEFAULT 0,
  scope_json TEXT, stage_results_json TEXT DEFAULT '{}',
  scanner_results_json TEXT DEFAULT '{}');
CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id TEXT NOT NULL,
  fingerprint TEXT NOT NULL, host TEXT, port INTEGER, url TEXT,
  title TEXT NOT NULL, severity TEXT, template_id TEXT, cve TEXT, cvss REAL,
  epss REAL, in_kev INTEGER DEFAULT 0, confidence REAL DEFAULT 0.5,
  internet_facing INTEGER DEFAULT 1, auth_required INTEGER DEFAULT 0,
  state_changing INTEGER DEFAULT 0, status TEXT DEFAULT 'open', source TEXT,
  description TEXT, evidence TEXT, remediation TEXT, raw TEXT, score REAL DEFAULT 0,
  poc TEXT, created TEXT);
CREATE UNIQUE INDEX IF NOT EXISTS ux_fp ON findings(scan_id, fingerprint);
CREATE TABLE IF NOT EXISTS scan_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id TEXT NOT NULL,
  event_type TEXT NOT NULL, data TEXT NOT NULL, created TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS ix_scan_events_scan_id_id ON scan_events(scan_id,id);
CREATE TABLE IF NOT EXISTS scan_assets (
  id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id TEXT NOT NULL, host TEXT NOT NULL,
  port INTEGER, scheme TEXT, path TEXT, source TEXT,
  first_seen TEXT NOT NULL, UNIQUE(scan_id,host,port,scheme,path));
CREATE TABLE IF NOT EXISTS auth_profiles (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  allow_json TEXT NOT NULL DEFAULT '[]',
  allow_cidrs_json TEXT NOT NULL DEFAULT '[]',
  sessions_json TEXT NOT NULL DEFAULT '[]',
  created TEXT NOT NULL,
  updated TEXT NOT NULL);
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Store:
    def __init__(self, path):
        self._lock = threading.Lock()
        self._c = sqlite3.connect(str(path), check_same_thread=False)
        self._c.row_factory = sqlite3.Row
        with self._lock:
            self._c.executescript(SCHEMA)
            self._migrate()
            self._c.commit()

    def _migrate(self) -> None:
        columns = {
            row["name"] for row in self._c.execute("PRAGMA table_info(scans)").fetchall()
        }
        additions = {
            "started": "TEXT",
            "duration_seconds": "REAL",
            "current_stage": "TEXT",
            "completed_stages": "TEXT DEFAULT '[]'",
            "completed_tasks": "INTEGER DEFAULT 0",
            "total_tasks": "INTEGER DEFAULT 0",
            "scope_json": "TEXT",
            "stage_results_json": "TEXT DEFAULT '{}'",
            "scanner_results_json": "TEXT DEFAULT '{}'",
        }
        for column, definition in additions.items():
            if column not in columns:
                self._c.execute(f"ALTER TABLE scans ADD COLUMN {column} {definition}")
        self._c.execute("UPDATE scans SET status='completed' WHERE status='done'")
        self._c.execute("UPDATE scans SET status='pending' WHERE status='queued'")

    def create_scan(self, s: Scan) -> None:
        if s.status not in SCAN_STATUSES:
            raise ValueError(f"invalid scan status: {s.status}")
        with self._lock:
            try:
                self._c.execute("INSERT INTO scans (id,program,scope_file,stages,intrusive,status,"
                                "created) VALUES (?,?,?,?,?,?,?)",
                                (s.id, s.program, s.scope_file, ",".join(s.stages),
                                 int(s.intrusive), s.status, _now()))
                self._c.commit()
            except sqlite3.DatabaseError as exc:
                self._c.rollback()
                raise RuntimeError(f"could not create scan: {exc}") from exc

    def set_scan_status(self, sid: str, status: str, error=None) -> None:
        if status not in SCAN_STATUSES:
            raise ValueError(f"invalid scan status: {status}")
        safe_error = redact_text(str(error))[:2000] if error else None
        now = _now()
        with self._lock:
            try:
                current = self._c.execute(
                    "SELECT status,started FROM scans WHERE id=?", (sid,)
                ).fetchone()
                if current is None:
                    raise KeyError(f"scan not found: {sid}")
                if current["status"] in TERMINAL_SCAN_STATUSES:
                    if current["status"] != status:
                        raise ValueError(f"cannot transition terminal scan from {current['status']}")
                started = current["started"]
                finished = now if status in TERMINAL_SCAN_STATUSES else None
                if status == "running" and not started:
                    started = now
                duration = None
                if started and finished:
                    start_dt = datetime.fromisoformat(started)
                    end_dt = datetime.fromisoformat(finished)
                    duration = max(0.0, (end_dt - start_dt).total_seconds())
                self._c.execute(
                    "UPDATE scans SET status=?,error=?,started=?,finished=?,"
                    "duration_seconds=? WHERE id=?",
                    (status, safe_error, started, finished, duration, sid),
                )
                self._c.commit()
            except sqlite3.DatabaseError as exc:
                self._c.rollback()
                raise RuntimeError(f"could not update scan status: {exc}") from exc

    def get_scan(self, sid: str):
        with self._lock:
            r = self._c.execute("SELECT * FROM scans WHERE id=?", (sid,)).fetchone()
        return dict(r) if r else None

    def latest_scan(self):
        with self._lock:
            r = self._c.execute("SELECT * FROM scans ORDER BY created DESC LIMIT 1").fetchone()
        return dict(r) if r else None

    def scans(self):
        with self._lock:
            return [dict(r) for r in self._c.execute(
                "SELECT * FROM scans ORDER BY created DESC").fetchall()]

    def update_scan_progress(self, sid: str, *, stage: str | None = None,
                             completed_stages: list[str] | None = None,
                             completed_tasks: int | None = None,
                             total_tasks: int | None = None) -> None:
        fields = {}
        if stage is not None:
            fields["current_stage"] = stage
        if completed_stages is not None:
            fields["completed_stages"] = json.dumps(completed_stages)
        if completed_tasks is not None:
            fields["completed_tasks"] = max(0, int(completed_tasks))
        if total_tasks is not None:
            fields["total_tasks"] = max(0, int(total_tasks))
        if not fields:
            return
        columns = ", ".join(f"{key}=?" for key in fields)
        with self._lock:
            self._c.execute(
                f"UPDATE scans SET {columns} WHERE id=?", (*fields.values(), sid)
            )
            self._c.commit()

    def update_scan_execution(
        self, sid: str, *, stage_results: dict, scanner_results: dict
    ) -> None:
        with self._lock:
            try:
                self._c.execute(
                    "UPDATE scans SET stage_results_json=?,scanner_results_json=? WHERE id=?",
                    (
                        json.dumps(redact(stage_results), separators=(",", ":"), default=str),
                        json.dumps(redact(scanner_results), separators=(",", ":"), default=str),
                        sid,
                    ),
                )
                self._c.commit()
            except sqlite3.DatabaseError as exc:
                self._c.rollback()
                raise RuntimeError(f"could not update scanner execution results: {exc}") from exc

    def update_scan_scope(self, sid: str, scope: dict) -> None:
        with self._lock:
            self._c.execute(
                "UPDATE scans SET scope_json=? WHERE id=?",
                (json.dumps(scope, separators=(",", ":")), sid),
            )
            self._c.commit()

    def add_event(self, sid: str, event_type: str, data: dict | None = None) -> int:
        payload = json.dumps(redact(data or {}), default=str)
        with self._lock:
            cursor = self._c.execute(
                "INSERT INTO scan_events (scan_id,event_type,data,created) VALUES (?,?,?,?)",
                (sid, event_type, payload, _now()),
            )
            self._c.commit()
            return int(cursor.lastrowid)

    def events(self, sid: str, after: int = 0, limit: int = 500):
        with self._lock:
            rows = self._c.execute(
                "SELECT id,event_type,data,created FROM scan_events "
                "WHERE scan_id=? AND id>? ORDER BY id LIMIT ?",
                (sid, after, limit),
            ).fetchall()
        return [
            {"id": row["id"], "type": row["event_type"],
             "data": json.loads(row["data"]), "created": row["created"]}
            for row in rows
        ]

    def add_asset(self, sid: str, *, host: str, port: int | None = None,
                  scheme: str = "https", path: str = "/", source: str = "scope") -> None:
        with self._lock:
            existing = self._c.execute(
                "SELECT id FROM scan_assets WHERE scan_id=? AND host=? AND port IS ? "
                "AND scheme=? AND path=?",
                (sid, host, port, scheme, path),
            ).fetchone()
            if existing:
                self._c.execute(
                    "UPDATE scan_assets SET source=? WHERE id=?", (source, existing["id"])
                )
            else:
                self._c.execute(
                    "INSERT INTO scan_assets (scan_id,host,port,scheme,path,source,first_seen) "
                    "VALUES (?,?,?,?,?,?,?)",
                    (sid, host, port, scheme, path, source, _now()),
                )
            self._c.commit()

    def assets(self, sid: str):
        with self._lock:
            rows = self._c.execute(
                "SELECT host,port,scheme,path,source,first_seen FROM scan_assets "
                "WHERE scan_id=? ORDER BY host,port,path",
                (sid,),
            ).fetchall()
        return [dict(row) for row in rows]

    def add(self, f: Finding) -> bool:
        safe = {
            "host": redact_text(f.host),
            "url": redact_text(f.url) if f.url else None,
            "title": redact_text(f.title),
            "description": redact_text(f.description),
            "evidence": redact_text(f.evidence),
            "remediation": redact_text(f.remediation),
            "raw": json.dumps(redact(f.raw), default=str),
            "poc": redact_text(f.poc) if f.poc else None,
        }
        with self._lock:
            cur = self._c.execute(
                "INSERT OR IGNORE INTO findings (scan_id,fingerprint,host,port,url,title,"
                "severity,template_id,cve,cvss,epss,in_kev,confidence,internet_facing,"
                "auth_required,state_changing,status,source,description,evidence,remediation,"
                "raw,score,poc,created) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (f.scan_id, f.fingerprint(), safe["host"], f.port, safe["url"], safe["title"], f.severity,
                 f.template_id, f.cve, f.cvss, f.epss, int(f.in_kev), f.confidence,
                 int(f.internet_facing), int(f.auth_required), int(f.state_changing),
                 f.status, f.source, safe["description"], safe["evidence"], safe["remediation"],
                 safe["raw"], f.score, safe["poc"], _now()))
            self._c.commit()
            return cur.rowcount > 0

    def refresh(self, f: Finding) -> None:
        safe = {
            "description": redact_text(f.description),
            "evidence": redact_text(f.evidence),
            "remediation": redact_text(f.remediation),
            "raw": json.dumps(redact(f.raw), default=str),
        }
        with self._lock:
            self._c.execute(
                "UPDATE findings SET epss=?,in_kev=?,confidence=?,severity=?,status=?,"
                "description=?,evidence=?,remediation=?,raw=?,score=? "
                "WHERE scan_id=? AND fingerprint=?",
                (f.epss, int(f.in_kev), f.confidence, f.severity, f.status,
                 safe["description"], safe["evidence"], safe["remediation"], safe["raw"],
                 f.score, f.scan_id, f.fingerprint()),
            )
            self._c.commit()

    def update(self, fid: int, **kw) -> None:
        if not kw:
            return
        if isinstance(fid, bool) or not isinstance(fid, int) or fid <= 0:
            raise ValueError("finding id must be a positive integer")
        invalid = set(kw) - FINDING_UPDATE_FIELDS
        if invalid:
            raise ValueError(f"invalid finding update field(s): {', '.join(sorted(invalid))}")
        if "status" in kw and kw["status"] not in FINDING_STATUSES:
            raise ValueError(f"invalid finding status: {kw['status']}")
        values = []
        for key, value in kw.items():
            if key == "raw":
                value = json.dumps(redact(value), default=str)
            elif isinstance(value, str):
                value = redact_text(value)
            values.append(value)
        cols = ", ".join(f"{k}=?" for k in kw)
        with self._lock:
            try:
                self._c.execute(f"UPDATE findings SET {cols} WHERE id=?", (*values, fid))
                self._c.commit()
            except sqlite3.DatabaseError as exc:
                self._c.rollback()
                raise RuntimeError(f"could not update finding {fid}: {exc}") from exc

    def get(self, fid: int):
        with self._lock:
            r = self._c.execute("SELECT * FROM findings WHERE id=?", (fid,)).fetchone()
        return dict(r) if r else None

    def get_by_fingerprint(self, sid: str, fingerprint: str):
        with self._lock:
            row = self._c.execute(
                "SELECT * FROM findings WHERE scan_id=? AND fingerprint=?",
                (sid, fingerprint),
            ).fetchone()
        return dict(row) if row else None

    def dashboard_summary(self):
        with self._lock:
            scan_row = self._c.execute(
                "SELECT COUNT(*) AS assessments, "
                "COUNT(DISTINCT program) AS projects FROM scans"
            ).fetchone()
            target_row = self._c.execute(
                "SELECT COUNT(DISTINCT host) AS targets FROM scan_assets"
            ).fetchone()
            findings = self._c.execute(
                "SELECT severity,COUNT(*) AS count FROM findings "
                "WHERE status NOT IN ('false_positive','fixed') GROUP BY severity"
            ).fetchall()
            recent = self._c.execute(
                "SELECT id,program,status,created,started,finished,current_stage,"
                "completed_tasks,total_tasks FROM scans ORDER BY created DESC LIMIT 8"
            ).fetchall()
            latest_findings = self._c.execute(
                "SELECT id,scan_id,title,severity,host,url,score,status,created "
                "FROM findings WHERE status NOT IN ('false_positive','fixed') "
                "ORDER BY created DESC LIMIT 8"
            ).fetchall()
        distribution = {key: 0 for key in ("critical", "high", "medium", "low", "info")}
        for row in findings:
            if row["severity"] in distribution:
                distribution[row["severity"]] = row["count"]
        return {
            "assessments": scan_row["assessments"],
            "projects": scan_row["projects"],
            "targets": target_row["targets"],
            "findings": sum(distribution.values()),
            "severity": distribution,
            "recent_scans": [dict(row) for row in recent],
            "recent_findings": [dict(row) for row in latest_findings],
        }

    def findings(self, sid: str | None = None, min_score: float = 0, severity=None,
                 status=None, category=None, limit: int = 1000):
        q = "SELECT * FROM findings WHERE score>=?"
        args = [min_score]
        if sid is not None:
            q += " AND scan_id=?"
            args.append(sid)
        if severity:
            q += " AND severity=?"
            args.append(severity)
        if status:
            q += " AND status=?"
            args.append(status)
        if category:
            q += " AND source=?"
            args.append(category)
        q += " ORDER BY score DESC LIMIT ?"
        args.append(max(1, min(int(limit), 2000)))
        with self._lock:
            return [dict(r) for r in self._c.execute(q, args).fetchall()]

    def counts(self, sid: str):
        with self._lock:
            rows = self._c.execute("SELECT severity,COUNT(*) n FROM findings WHERE scan_id=? "
                                   "GROUP BY severity", (sid,)).fetchall()
        out = {s: 0 for s in ("info", "low", "medium", "high", "critical")}
        for r in rows:
            out[r["severity"]] = r["n"]
        out["total"] = sum(out.values())
        return out

    def create_auth_profile(
        self, pid: str, name: str, allow: list[str], allow_cidrs: list[str],
        sessions: list[dict],
    ) -> dict:
        now = _now()
        with self._lock:
            try:
                self._c.execute(
                    "INSERT INTO auth_profiles (id,name,allow_json,allow_cidrs_json,"
                    "sessions_json,created,updated) VALUES (?,?,?,?,?,?,?)",
                    (
                        pid, name,
                        json.dumps(allow, separators=(",", ":")),
                        json.dumps(allow_cidrs, separators=(",", ":")),
                        json.dumps(sessions, separators=(",", ":")),
                        now, now,
                    ),
                )
                self._c.commit()
            except sqlite3.IntegrityError as exc:
                self._c.rollback()
                raise ValueError(f"authentication profile '{name}' already exists") from exc
            except sqlite3.DatabaseError as exc:
                self._c.rollback()
                raise RuntimeError(f"could not create authentication profile: {exc}") from exc
        return self.get_auth_profile(pid)

    def auth_profiles(self) -> list[dict]:
        with self._lock:
            rows = self._c.execute(
                "SELECT id,name,allow_json,allow_cidrs_json,sessions_json,created,updated "
                "FROM auth_profiles ORDER BY updated DESC, name ASC"
            ).fetchall()
        return [self._decode_profile(row) for row in rows]

    def get_auth_profile(self, pid: str) -> dict | None:
        with self._lock:
            row = self._c.execute(
                "SELECT id,name,allow_json,allow_cidrs_json,sessions_json,created,updated "
                "FROM auth_profiles WHERE id=?",
                (pid,),
            ).fetchone()
        return self._decode_profile(row) if row else None

    def delete_auth_profile(self, pid: str) -> bool:
        with self._lock:
            cur = self._c.execute("DELETE FROM auth_profiles WHERE id=?", (pid,))
            self._c.commit()
            return cur.rowcount > 0

    @staticmethod
    def _decode_profile(row) -> dict:
        return {
            "id": row["id"],
            "name": row["name"],
            "allow": json.loads(row["allow_json"] or "[]"),
            "allow_cidrs": json.loads(row["allow_cidrs_json"] or "[]"),
            "sessions": json.loads(row["sessions_json"] or "[]"),
            "created": row["created"],
            "updated": row["updated"],
        }
