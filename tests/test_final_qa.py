from __future__ import annotations

import csv
import io
import json
import threading
import time
import tracemalloc
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import fitz  # PyMuPDF
import pytest
from fastapi.testclient import TestClient

from kestrel.models import Finding, Scan
from kestrel.report import render
from kestrel.scan_service import ScanManager
from kestrel.store import Store


def _action_headers():
    return {"X-Kestrel-Action": "confirm"}


@pytest.fixture
def qa_client(tmp_path, monkeypatch):
    from kestrel import api

    database = Store(tmp_path / "qa.db")
    config = api.settings.model_copy(update={
        "db_path": tmp_path / "qa.db",
        "artifacts": tmp_path / "artifacts",
        "dashboard_token": "",
        "intrusive": False,
        "interactsh_server": "",
        "max_concurrent_scans": 2,
        "global_rps": 50.0,
        "per_host_rps": 50.0,
        "request_timeout": 3,
    })
    monkeypatch.setattr(api, "store", database)
    monkeypatch.setattr(api, "settings", config)
    monkeypatch.setattr(api, "manager", ScanManager(database, config))
    with TestClient(api.app, client=("127.0.0.1", 54321)) as client:
        yield client, database


def _wait_terminal(client: TestClient, scan_id: str, timeout_s: float = 20.0) -> dict:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        status = client.get(f"/api/scans/{scan_id}/status").json()
        if status["status"] not in {"pending", "running"}:
            return status
        time.sleep(0.05)
    raise AssertionError(f"Scan {scan_id} did not finish within {timeout_s}s")


def test_qa_finding_accuracy_hardened_vs_vulnerable(qa_client):
    client, _ = qa_client

    class MatrixHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/hardened":
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
                self.send_header("Permissions-Policy", "geolocation=()")
                self.send_header("Set-Cookie", "session=securetokenvalue123; HttpOnly; SameSite=Strict")
                self.end_headers()
                self.wfile.write(b"<html><title>Hardened</title><body>ok</body></html>")
                return
            if self.path == "/vuln":
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                origin = self.headers.get("Origin")
                if origin:
                    self.send_header("Access-Control-Allow-Origin", origin)
                    self.send_header("Access-Control-Allow-Credentials", "true")
                self.send_header("Set-Cookie", "sid=weak1; Path=/")
                self.end_headers()
                self.wfile.write(b"<html><body>phpinfo()</body></html>")
                return
            if self.path == "/vuln/.env":
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(b"APP_ENV=staging\n")
                return
            self.send_response(404)
            self.end_headers()

        def do_OPTIONS(self):
            if self.path == "/vuln":
                self.send_response(200)
                self.send_header("Allow", "GET, POST, PUT, DELETE")
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Allow", "GET, HEAD")
            self.end_headers()

        def log_message(self, *args):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), MatrixHandler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        # 1. Hardened target -> 0 findings (zero false positives)
        r1 = client.post("/api/scans", json={
            "assessment_name": "Hardened Target",
            "target_url": f"http://127.0.0.1:{port}/hardened",
            "assessment_mode": "basic",
            "authorization_confirmed": True,
            "allow_cidrs": ["127.0.0.1/32"],
            "stages": ["probe", "detect"],
        }, headers=_action_headers())
        sid1 = r1.json()["id"]
        st1 = _wait_terminal(client, sid1)
        assert st1["status"] == "completed"
        res1 = client.get(f"/api/scans/{sid1}/results").json()
        assert res1["counts"]["total"] == 0

        # 2. Vulnerable target -> detects headers, cors, cors-null, cookies, exposed .env, methods, disclosure
        r2 = client.post("/api/scans", json={
            "assessment_name": "Vulnerable Target",
            "target_url": f"http://127.0.0.1:{port}/vuln",
            "assessment_mode": "basic",
            "authorization_confirmed": True,
            "allow_cidrs": ["127.0.0.1/32"],
            "stages": ["probe", "detect"],
        }, headers=_action_headers())
        sid2 = r2.json()["id"]
        st2 = _wait_terminal(client, sid2)
        assert st2["status"] == "completed"
        res2 = client.get(f"/api/scans/{sid2}/results").json()
        sources = {f["source"] for f in res2["security_findings"]}
        assert {"headers", "cors", "cors-null", "cookies", "exposed", "methods", "disclosure"} <= sources
        assert res2["counts"]["confirmed"] >= 3
        assert res2["counts"]["configuration"] >= 6
    finally:
        srv.shutdown()
        srv.server_close()


def test_qa_concurrent_and_repeated_assessments_and_lab_mode(qa_client):
    client, _ = qa_client

    class FastHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><body>hello</body></html>")

        def do_OPTIONS(self):
            self.send_response(204)
            self.end_headers()

        def log_message(self, *args):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), FastHandler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        tracemalloc.start()
        t0 = time.perf_counter()
        # Launch 2 concurrent Basic scans
        sids = []
        for idx in range(2):
            resp = client.post("/api/scans", json={
                "assessment_name": f"Concurrent {idx}",
                "target_url": f"http://127.0.0.1:{port}/",
                "assessment_mode": "basic",
                "authorization_confirmed": True,
                "allow_cidrs": ["127.0.0.1/32"],
                "stages": ["probe", "detect"],
            }, headers=_action_headers())
            assert resp.status_code == 202
            sids.append(resp.json()["id"])

        for sid in sids:
            assert _wait_terminal(client, sid)["status"] == "completed"

        # Lab mode (non-intrusive) with optional external tools missing -> partially_completed or unavailable_dependency
        lab_resp = client.post("/api/scans", json={
            "assessment_name": "Lab Mode Check",
            "target_url": f"http://127.0.0.1:{port}/",
            "assessment_mode": "lab",
            "authorization_confirmed": True,
            "allow_cidrs": ["127.0.0.1/32"],
            "stages": ["recon", "probe", "detect"],
        }, headers=_action_headers())
        assert lab_resp.status_code == 202
        lab_st = _wait_terminal(client, lab_resp.json()["id"])
        assert lab_st["status"] == "partially_completed"
        elapsed = time.perf_counter() - t0
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        assert elapsed < 20.0
        assert peak_bytes < 100 * 1024 * 1024
    finally:
        srv.shutdown()
        srv.server_close()


def test_qa_pdf_layout_no_overlapping_blocks_and_html_xss_escaping(qa_client):
    client, store = qa_client
    scan = Scan(id="qa-pdf-1", program="<script>alert(1)</script>", stages=["probe", "detect"])
    store.create_scan(scan)
    store.set_scan_status("qa-pdf-1", "completed")
    store.add_asset("qa-pdf-1", host="qa.example", scheme="https", path="/")
    store.add(Finding(
        scan_id="qa-pdf-1",
        host="qa.example",
        title="Reflected <img src=x onerror=alert(1)> Header",
        source="headers",
        severity="medium",
        evidence="<script>xss</script>",
        remediation="Escape output & configure CSP.",
        confidence=0.9,
    ))

    # HTML escaping check
    html_resp = client.get("/api/reports/qa-pdf-1?fmt=html")
    assert html_resp.status_code == 200
    assert "<script>alert(1)</script>" not in html_resp.text
    assert "<img src=x onerror=alert(1)>" not in html_resp.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_resp.text

    # PDF layout & overlap check using PyMuPDF (fitz)
    pdf_resp = client.get("/api/reports/qa-pdf-1?fmt=pdf")
    assert pdf_resp.status_code == 200
    doc = fitz.open(stream=pdf_resp.content, filetype="pdf")
    assert doc.page_count >= 2
    for page_num in range(doc.page_count):
        page = doc[page_num]
        blocks = [b for b in page.get_text("blocks") if b[4].strip()]
        assert len(blocks) > 0
        # Verify no two text blocks have significant vertical+horizontal overlap
        for i in range(len(blocks)):
            r1 = fitz.Rect(blocks[i][:4])
            for j in range(i + 1, len(blocks)):
                r2 = fitz.Rect(blocks[j][:4])
                inter = r1 & r2
                if not inter.is_empty:
                    overlap_area = inter.get_area()
                    min_area = min(r1.get_area(), r2.get_area())
                    assert overlap_area / max(min_area, 1.0) < 0.15

    # All dashboard pages' backing APIs respond 200
    for ep in (
        "/api/dashboard", "/api/scans", "/api/scans/qa-pdf-1",
        "/api/scans/qa-pdf-1/status", "/api/scans/qa-pdf-1/results",
        "/api/scans/qa-pdf-1/logs", "/api/scans/qa-pdf-1/targets",
        "/api/findings?scan=qa-pdf-1", "/api/reports",
        "/api/system/dependencies", "/api/system/capabilities",
        "/api/system/cli-help", "/api/auth-profiles",
    ):
        assert client.get(ep).status_code == 200


@pytest.mark.asyncio
async def test_external_scanners_are_contained_by_default(tmp_path):
    import ipaddress
    from kestrel.adapters.recon import Nmap
    from kestrel.config import Settings
    from kestrel.console import KestrelConsole
    from kestrel.context import Context
    from kestrel.dependencies import DependencyResult
    from kestrel.models import Target
    from kestrel.orchestrator import Orchestrator
    from kestrel.scope import Scope

    cfg = Settings(_env_file=None, db_path=tmp_path / "ext.db", artifacts=tmp_path / "art")
    assert cfg.allow_external_scanners is False
    scope = Scope(allow=["127.0.0.1"], cidrs=[ipaddress.ip_network("127.0.0.1/32")])
    ctx = Context(
        scan_id="ext1", cfg=cfg, scope=scope, store=Store(tmp_path / "ext.db"),
        log=KestrelConsole(quiet=True),
        scanner_dependencies={
            "nmap": DependencyResult(
                "nmap", "ports", ("nmap",), "available", "7.95", "nmap",
                None, "7.x", "", "", False, False, "",
            )
        },
    )
    outcome = await Orchestrator(cfg).run(Nmap(), Target(host="127.0.0.1", port=80, scheme="http"), ctx)
    assert outcome.status == "skipped"
    assert "KESTREL_ALLOW_EXTERNAL_SCANNERS=true" in (outcome.error or "")
