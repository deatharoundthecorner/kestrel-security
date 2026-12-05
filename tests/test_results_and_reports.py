from __future__ import annotations

import csv
import io
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from fastapi.testclient import TestClient
from pypdf import PdfReader

from kestrel.models import Finding
from kestrel.scan_service import ScanManager
from kestrel.store import Store


def _action_headers():
    return {"X-Kestrel-Action": "confirm"}


@pytest.fixture
def results_client(tmp_path, monkeypatch):
    from kestrel import api

    database = Store(tmp_path / "results.db")
    config = api.settings.model_copy(update={
        "db_path": tmp_path / "results.db",
        "artifacts": tmp_path / "artifacts",
        "dashboard_token": "",
        "intrusive": False,
        "interactsh_server": "",
        "max_concurrent_scans": 2,
        "request_timeout": 2,
    })
    monkeypatch.setattr(api, "store", database)
    monkeypatch.setattr(api, "settings", config)
    monkeypatch.setattr(api, "manager", ScanManager(database, config))
    with TestClient(api.app, client=("127.0.0.1", 54321)) as client:
        yield client, database


def _wait_terminal(client: TestClient, scan_id: str, timeout_s: float = 15.0) -> dict:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        status = client.get(f"/api/scans/{scan_id}/status").json()
        if status["status"] not in {"pending", "running"}:
            return status
        time.sleep(0.05)
    raise AssertionError(f"Scan {scan_id} did not finish within {timeout_s}s")


def test_basic_assessment_mode_completes_without_optional_tools(results_client):
    client, store = results_client

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/app":
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Server", "SyntheticHTTP/1.0")
                self.end_headers()
                self.wfile.write(b"<html><title>Basic Target</title><body>ok</body></html>")
                return
            self.send_response(404)
            self.end_headers()

        def do_OPTIONS(self):
            self.send_response(204)
            self.end_headers()

        def log_message(self, *args):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        resp = client.post("/api/scans", json={
            "assessment_name": "Basic Mode Test",
            "target_url": f"http://127.0.0.1:{port}/app",
            "assessment_mode": "basic",
            "authorization_confirmed": True,
            "allow_cidrs": ["127.0.0.1/32"],
            "stages": ["probe", "detect"],
        }, headers=_action_headers())
        assert resp.status_code == 202
        sid = resp.json()["id"]
        st = _wait_terminal(client, sid)
        assert st["status"] == "completed"

        results = client.get(f"/api/scans/{sid}/results").json()
        assert results["scan"]["assessment_mode"] == "basic"
        assert results["target_info"]["http_status"] == 200
        assert "SyntheticHTTP/1.0" in results["target_info"]["server"]
        assert isinstance(results["target_info"]["response_time_ms"], float)
        assert results["counts"]["total"] >= 5
        assert results["network_services"] == []
        assert any(t["name"] == "nuclei" for t in results["unavailable_tools"])
        assert len(results["coverage"]) == 8
    finally:
        srv.shutdown()
        srv.server_close()


def test_basic_assessment_mode_fails_when_target_unreachable(results_client):
    client, _ = results_client
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        closed_port = sock.getsockname()[1]

    resp = client.post("/api/scans", json={
        "target_url": f"http://127.0.0.1:{closed_port}/",
        "assessment_mode": "basic",
        "authorization_confirmed": True,
        "allow_cidrs": ["127.0.0.1/32"],
        "stages": ["probe"],
    }, headers=_action_headers())
    sid = resp.json()["id"]
    st = _wait_terminal(client, sid)
    assert st["status"] == "failed"


def test_results_separates_network_services_and_isolates_scans_and_generates_all_reports(results_client):
    client, store = results_client
    from kestrel.models import Scan

    s1 = Scan(id="scan-one", program="Site One", stages=["probe", "ports", "detect"])
    s2 = Scan(id="scan-two", program="Site Two", stages=["detect"])
    store.create_scan(s1)
    store.create_scan(s2)
    store.set_scan_status("scan-one", "completed")
    store.set_scan_status("scan-two", "completed")
    store.add_asset("scan-one", host="one.example", scheme="https", path="/")
    store.add_event("scan-one", "http_probe", {
        "url": "https://one.example/", "final_url": "https://one.example/",
        "redirected": False, "status_code": 200, "protocol": "HTTPS",
        "response_time_ms": 42.5, "server": "nginx",
    })
    store.add_event("scan-one", "warning", {"message": "Bearer secret123 should redact"})
    store.add(Finding(
        scan_id="scan-one", host="one.example", title="Missing Content-Security-Policy",
        source="headers", severity="medium", evidence="HTTP 200; header absent",
        remediation="Add CSP.", confidence=0.9,
    ))
    store.add(Finding(
        scan_id="scan-one", host="one.example", port=443, title="Open port 443 (https)",
        source="nmap", severity="info", evidence="https", description="Exposed service https",
        confidence=0.9,
    ))
    store.add(Finding(
        scan_id="scan-two", host="two.example", title="Unrelated Scan Two Finding",
        source="disclosure", severity="high", evidence="secret", confidence=0.9,
    ))

    res1 = client.get("/api/scans/scan-one/results").json()
    assert res1["counts"]["total"] == 1
    assert res1["severity_summary"]["medium"] == 1
    assert res1["severity_summary"]["info"] == 0
    assert len(res1["network_services"]) == 1
    assert res1["network_services"][0]["port"] == 443
    assert all("Unrelated Scan Two" not in f["title"] for f in res1["security_findings"])

    logs_warn = client.get("/api/scans/scan-one/logs?level=WARNING").json()
    assert len(logs_warn) == 1
    assert "secret123" not in logs_warn[0]["message"]

    # JSON, CSV, HTML, SARIF, PDF reports
    j = client.get("/api/reports/scan-one?fmt=json")
    assert j.status_code == 200
    assert j.json()["scan"]["id"] == "scan-one"

    c = client.get("/api/reports/scan-one?fmt=csv")
    assert c.status_code == 200
    rows = list(csv.DictReader(io.StringIO(c.text)))
    assert len(rows) == 2

    p = client.get("/api/reports/scan-one?fmt=pdf")
    assert p.status_code == 200
    assert p.content.startswith(b"%PDF-")
    reader = PdfReader(io.BytesIO(p.content))
    pdf_text = "\n".join(page.extract_text() or "" for page in reader.pages)
    assert "KESTREL Security Assessment Report" in pdf_text
    assert "Executive Summary" in pdf_text
    assert "Missing Content-Security-Policy" in pdf_text
    assert "Unrelated Scan Two" not in pdf_text

    h = client.get("/api/reports/scan-one?fmt=html")
    sr = client.get("/api/reports/scan-one?fmt=sarif")
    assert h.status_code == 200 and sr.status_code == 200
