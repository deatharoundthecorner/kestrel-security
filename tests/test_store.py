import sqlite3

import pytest

from kestrel.models import Finding, Scan
from kestrel.store import Store


def make(sid, title="t"):
    return Finding(scan_id=sid, host="a.com", title=title, source="test")


def test_dedupe(tmp_path):
    s = Store(tmp_path / "t.db")
    sc = Scan()
    s.create_scan(sc)
    assert s.add(make(sc.id))
    assert not s.add(make(sc.id))
    assert len(s.findings(sc.id)) == 1


def test_update_rejects_unapproved_fields(tmp_path):
    store = Store(tmp_path / "t.db")
    scan = Scan()
    store.create_scan(scan)
    store.add(make(scan.id))
    with pytest.raises(ValueError, match="invalid finding update field"):
        store.update(1, fingerprint="attacker-controlled")
    with pytest.raises(ValueError, match="invalid finding status"):
        store.update(1, status="anything")


def test_scan_statuses_are_terminal_and_record_completion(tmp_path):
    store = Store(tmp_path / "t.db")
    scan = Scan()
    store.create_scan(scan)
    assert store.get_scan(scan.id)["status"] == "pending"
    store.set_scan_status(scan.id, "running")
    store.set_scan_status(scan.id, "failed", "Authorization: Bearer top-secret")
    result = store.get_scan(scan.id)
    assert result["status"] == "failed"
    assert result["finished"]
    assert "top-secret" not in result["error"]
    with pytest.raises(ValueError, match="terminal scan"):
        store.set_scan_status(scan.id, "completed")


def test_legacy_database_migration_preserves_scan_and_finding_records(tmp_path):
    database = tmp_path / "legacy.db"
    connection = sqlite3.connect(database)
    connection.executescript("""
      CREATE TABLE scans (
        id TEXT PRIMARY KEY, program TEXT, scope_file TEXT, stages TEXT,
        intrusive INTEGER DEFAULT 0, status TEXT DEFAULT 'queued', error TEXT,
        created TEXT, finished TEXT
      );
      INSERT INTO scans VALUES
        ('old1','legacy','scope.yaml','detect',0,'done',NULL,'2026-01-01',NULL),
        ('old2','legacy','scope.yaml','detect',0,'queued',NULL,'2026-01-02',NULL);
    """)
    connection.commit()
    connection.close()

    store = Store(database)
    assert store.get_scan("old1")["status"] == "completed"
    assert store.get_scan("old2")["status"] == "pending"
    assert store.get_scan("old1")["program"] == "legacy"
    columns = {row["name"] for row in store._c.execute("PRAGMA table_info(scans)")}
    assert {
        "started", "duration_seconds", "current_stage", "scope_json",
        "stage_results_json", "scanner_results_json",
    } <= columns
    store.update_scan_execution(
        "old1",
        stage_results={"detect": {"status": "partially_completed"}},
        scanner_results={"nuclei": {"status": "unavailable_dependency"}},
    )
    migrated = store.get_scan("old1")
    assert '"partially_completed"' in migrated["stage_results_json"]
    assert '"unavailable_dependency"' in migrated["scanner_results_json"]


def test_asset_upsert_deduplicates_null_ports(tmp_path):
    store = Store(tmp_path / "assets.db")
    scan = Scan()
    store.create_scan(scan)
    store.add_asset(scan.id, host="owned.example", port=None, path="/", source="scope")
    store.add_asset(scan.id, host="owned.example", port=None, path="/", source="discovery")
    assets = store.assets(scan.id)
    assert len(assets) == 1
    assert assets[0]["source"] == "discovery"


def test_finding_evidence_and_events_are_redacted_before_persistence(tmp_path):
    store = Store(tmp_path / "redacted.db")
    scan = Scan()
    store.create_scan(scan)
    finding = Finding(
        scan_id=scan.id, host="owned.example", title="Token exposure",
        source="test", evidence="Authorization: Bearer abcdef-secret-token",
        url="https://owned.example/path?access_token=secret-value",
    )
    store.add(finding)
    store.add_event(scan.id, "warning", {
        "message": "Cookie: session=private-value",
    })
    saved = store.findings(scan.id)[0]
    assert "secret-value" not in saved["url"]
    assert "abcdef-secret-token" not in saved["evidence"]
    assert "private-value" not in store.events(scan.id)[0]["data"]["message"]
