from __future__ import annotations

import asyncio
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from fastapi.testclient import TestClient

from kestrel.models import Finding
from kestrel.scan_service import ScanManager
from kestrel.store import Store


def _action_headers():
    return {"X-Kestrel-Action": "confirm"}


@pytest.fixture
def api_client(tmp_path, monkeypatch):
    from kestrel import api

    database = Store(tmp_path / "api.db")
    config = api.settings.model_copy(update={
        "db_path": tmp_path / "api.db",
        "artifacts": tmp_path / "artifacts",
        "dashboard_token": "",
        "intrusive": False,
        "interactsh_server": "",
        "max_concurrent_scans": 1,
    })
    monkeypatch.setattr(api, "store", database)
    monkeypatch.setattr(api, "settings", config)
    monkeypatch.setattr(api, "manager", ScanManager(database, config))
    with TestClient(api.app, client=("127.0.0.1", 54321)) as client:
        yield client, database


def _scope_file(tmp_path):
    path = tmp_path / "scope.yaml"
    path.write_text(
        "program: api-test\nallow: [owned.example]\ndeny: []\n"
        "auth:\n  sessions:\n    - {name: operator, level: 1, headers: {Cookie: keyring://svc/acct}}\n",
        encoding="utf-8",
    )
    return path


def test_api_scan_lifecycle_progress_findings_reports_and_scope(
    tmp_path, monkeypatch, api_client
):
    from kestrel import scan_service

    client, store = api_client

    async def engine(scan_id, scope, cfg, active_store, stages, log, progress=None):
        active_store.set_scan_status(scan_id, "running")
        active_store.update_scan_progress(
            scan_id, stage="detect", completed_stages=[],
            completed_tasks=0, total_tasks=1,
        )
        await progress("stage_started", {"stage": "detect"})
        active_store.add_asset(scan_id, host="owned.example", scheme="https", path="/")
        finding = Finding(
            scan_id=scan_id, host="owned.example", title="Security header missing",
            source="headers", severity="medium", evidence="Strict-Transport-Security absent",
            remediation="Configure HSTS.", score=2.5,
        )
        active_store.add(finding)
        await progress("finding_discovered", {
            "finding": active_store.get_by_fingerprint(scan_id, finding.fingerprint()),
        })
        active_store.update_scan_progress(
            scan_id, stage="detect", completed_stages=["detect"],
            completed_tasks=1, total_tasks=1,
        )
        active_store.update_scan_execution(
            scan_id,
            stage_results={
                "detect": {"status": "partially_completed", "completed_tasks": 1,
                           "total_tasks": 2},
            },
            scanner_results={
                "nuclei": {"name": "nuclei", "status": "unavailable_dependency",
                           "error": "nuclei was not found on PATH."},
            },
        )
        active_store.set_scan_status(scan_id, "partially_completed")
        await progress("scan_partially_completed", {"status": "partially_completed"})

    monkeypatch.setattr(scan_service, "run_scan", engine)
    scope_path = _scope_file(tmp_path)
    response = client.post(
        "/api/scans",
        json={"scope_file": str(scope_path), "stages": ["detect"]},
        headers=_action_headers(),
    )
    assert response.status_code == 202
    scan_id = response.json()["id"]
    for _ in range(100):
        status = client.get(f"/api/scans/{scan_id}/status").json()
        if status["status"] in {"completed", "partially_completed", "failed"}:
            break
        time.sleep(0.01)
    assert status["status"] == "partially_completed"
    assert status["current_stage"] == "detect"
    assert status["completed_stages"] == ["detect"]
    assert status["completed_tasks"] == 1
    assert status["duration_seconds"] is not None
    details = client.get(f"/api/scans/{scan_id}").json()
    assert details["stage_results"]["detect"]["status"] == "partially_completed"
    assert details["scanner_results"]["nuclei"]["status"] == "unavailable_dependency"
    assert client.get("/api/dashboard").json()["findings"] == 1
    assert client.get(f"/api/scans/{scan_id}/targets").json()[0]["host"] == "owned.example"
    scope_response = client.get(f"/api/scans/{scan_id}/scope").json()
    assert scope_response["identities"][0]["has_credentials"] is True
    assert "Cookie" not in json.dumps(scope_response)
    assert client.get(f"/api/findings?scan={scan_id}&severity=medium").json()[0]["title"] == "Security header missing"
    events = client.get(f"/api/scans/{scan_id}/events").text
    assert "event: stage_started" in events
    assert "event: finding_discovered" in events
    assert "event: scan_partially_completed" in events
    assert client.patch(
        "/api/findings/1", json={"status": "reviewed"}, headers=_action_headers()
    ).json()["status"] == "reviewed"
    html = client.get(f"/api/reports/{scan_id}?fmt=html")
    sarif = client.get(f"/api/reports/{scan_id}?fmt=sarif")
    assert html.status_code == sarif.status_code == 200
    assert "security assessment" in html.text
    assert "Strict-Transport-Security absent" in html.text
    assert sarif.json()["version"] == "2.1.0"


def test_scan_start_rejects_missing_scope_and_intrusive_without_confirmation(tmp_path, api_client):
    client, _ = api_client
    scope_path = _scope_file(tmp_path)
    missing_action = client.post(
        "/api/scans", json={"scope_file": str(scope_path), "stages": ["detect"]}
    )
    assert missing_action.status_code == 403
    missing = client.post(
        "/api/scans", json={"scope_file": str(tmp_path / "missing.yaml")},
        headers=_action_headers(),
    )
    assert missing.status_code == 404
    intrusive = client.post(
        "/api/scans",
        json={"scope_file": str(scope_path), "stages": ["exploit"],
              "intrusive": True, "confirm_intrusive": False},
        headers=_action_headers(),
    )
    assert intrusive.status_code == 422
    exploit_without_intrusive = client.post(
        "/api/scans",
        json={"scope_file": str(scope_path), "stages": ["exploit"]},
        headers=_action_headers(),
    )
    assert exploit_without_intrusive.status_code == 422
    exploit_without_environment_opt_in = client.post(
        "/api/scans",
        json={"scope_file": str(scope_path), "stages": ["exploit"],
              "intrusive": True, "confirm_intrusive": True},
        headers=_action_headers(),
    )
    assert exploit_without_environment_opt_in.status_code == 422
    assert "KESTREL_INTRUSIVE=true" in exploit_without_environment_opt_in.json()["detail"]


def test_normal_stages_keep_intrusive_disabled_even_when_environment_allows_it(
    monkeypatch, api_client
):
    from kestrel import api, scan_service

    client, store = api_client
    manager_config = api.settings.model_copy(update={"intrusive": True})
    monkeypatch.setattr(api, "manager", ScanManager(store, manager_config))
    observed = {}

    async def engine(
        scan_id, scope, cfg, active_store, stages, log, progress=None, initial_target=None
    ):
        observed["intrusive"] = cfg.intrusive
        observed["stages"] = stages
        active_store.set_scan_status(scan_id, "running")
        active_store.set_scan_status(scan_id, "completed")

    monkeypatch.setattr(scan_service, "run_scan", engine)
    normal_stages = ["recon", "probe", "ports", "discover", "detect"]
    response = client.post(
        "/api/scans",
        json={
            "target_url": "http://127.0.0.1/",
            "authorization_confirmed": True,
            "allow_cidrs": ["127.0.0.1/32"],
            "stages": normal_stages,
            "intrusive": False,
            "confirm_intrusive": False,
        },
        headers=_action_headers(),
    )
    assert response.status_code == 202
    scan_id = response.json()["id"]
    for _ in range(100):
        if store.get_scan(scan_id)["status"] in {"completed", "failed"}:
            break
        time.sleep(0.01)

    assert store.get_scan(scan_id)["status"] == "completed"
    assert store.get_scan(scan_id)["intrusive"] == 0
    assert observed == {"intrusive": False, "stages": normal_stages}


def test_intrusive_environment_opt_in_only_required_for_intrusive_stages(
    monkeypatch, api_client
):
    from kestrel import scan_service

    client, store = api_client
    observed = {}

    async def engine(
        scan_id, scope, cfg, active_store, stages, log, progress=None, initial_target=None
    ):
        observed["intrusive"] = cfg.intrusive
        active_store.set_scan_status(scan_id, "running")
        active_store.set_scan_status(scan_id, "completed")

    monkeypatch.setattr(scan_service, "run_scan", engine)
    base = {
        "target_url": "http://127.0.0.1/",
        "authorization_confirmed": True,
        "allow_cidrs": ["127.0.0.1/32"],
        "intrusive": True,
        "confirm_intrusive": True,
    }

    non_intrusive_only = client.post(
        "/api/scans", json={**base, "stages": ["recon"]},
        headers=_action_headers(),
    )
    assert non_intrusive_only.status_code == 202
    scan_id = non_intrusive_only.json()["id"]
    for _ in range(100):
        if store.get_scan(scan_id)["status"] in {"completed", "failed"}:
            break
        time.sleep(0.01)
    assert store.get_scan(scan_id)["status"] == "completed"
    assert observed["intrusive"] is False

    intrusive_stage = client.post(
        "/api/scans", json={**base, "stages": ["detect"]},
        headers=_action_headers(),
    )
    assert intrusive_stage.status_code == 422
    assert "KESTREL_INTRUSIVE=true" in intrusive_stage.json()["detail"]


def test_intrusive_stage_runs_only_with_explicit_request_and_server_opt_in(
    monkeypatch, api_client
):
    from kestrel import api, scan_service

    client, store = api_client
    config = api.settings.model_copy(update={"intrusive": True})
    monkeypatch.setattr(api, "manager", ScanManager(store, config))
    observed = {}

    async def engine(
        scan_id, scope, cfg, active_store, stages, log, progress=None, initial_target=None
    ):
        observed["intrusive"] = cfg.intrusive
        observed["stages"] = stages
        active_store.set_scan_status(scan_id, "running")
        active_store.set_scan_status(scan_id, "completed")

    monkeypatch.setattr(scan_service, "run_scan", engine)
    response = client.post(
        "/api/scans",
        json={
            "target_url": "http://127.0.0.1/",
            "authorization_confirmed": True,
            "allow_cidrs": ["127.0.0.1/32"],
            "stages": ["detect"],
            "intrusive": True,
            "confirm_intrusive": True,
        },
        headers=_action_headers(),
    )
    assert response.status_code == 202
    scan_id = response.json()["id"]
    for _ in range(100):
        if store.get_scan(scan_id)["status"] in {"completed", "failed"}:
            break
        time.sleep(0.01)

    assert store.get_scan(scan_id)["status"] == "completed"
    assert store.get_scan(scan_id)["intrusive"] == 1
    assert observed == {"intrusive": True, "stages": ["detect"]}


def test_url_scan_requires_authorization_and_rejects_unsafe_urls(api_client):
    client, store = api_client
    headers = _action_headers()
    base = {"target_url": "https://example.com", "stages": ["detect"]}

    unauthorized = client.post("/api/scans", json=base, headers=headers)
    assert unauthorized.status_code == 422

    for url in (
        "ftp://example.com",
        "https://user:password@example.com",
        "https://example.com:invalid",
        "https://example.com:",
        "https://example.com/#fragment",
        "https://bad host/",
    ):
        response = client.post(
            "/api/scans",
            json={**base, "target_url": url, "authorization_confirmed": True},
            headers=headers,
        )
        assert response.status_code == 422, url
    assert store.scans() == []


def test_url_scan_preserves_target_and_requires_explicit_private_cidr(
    monkeypatch, api_client
):
    from kestrel import scan_service

    client, store = api_client
    observed = {}

    async def engine(
        scan_id, scope, cfg, active_store, stages, log, progress=None, initial_target=None
    ):
        observed["target"] = initial_target
        observed["scope"] = scope
        active_store.set_scan_status(scan_id, "running")
        active_store.set_scan_status(scan_id, "completed")

    monkeypatch.setattr(scan_service, "run_scan", engine)
    headers = _action_headers()
    body = {
        "target_url": "https://127.0.0.1:8443/admin?access_token=top-secret",
        "authorization_confirmed": True,
        "stages": ["detect"],
    }

    private_without_cidr = client.post("/api/scans", json=body, headers=headers)
    assert private_without_cidr.status_code == 422

    response = client.post(
        "/api/scans",
        json={**body, "allow_cidrs": ["127.0.0.1/32"]},
        headers=headers,
    )
    assert response.status_code == 202
    scan_id = response.json()["id"]
    for _ in range(100):
        if store.get_scan(scan_id)["status"] in {"completed", "failed"}:
            break
        time.sleep(0.01)

    assert store.get_scan(scan_id)["status"] == "completed"
    assert observed["target"].url == "https://127.0.0.1:8443/admin?access_token=top-secret"
    assert observed["scope"].allow == ["127.0.0.1"]
    assert store.get_scan(scan_id)["scope_file"] == "<URL assessment>"
    assert store.assets(scan_id)[0]["path"] == "/admin"
    assert "top-secret" not in json.dumps(store.get_scan(scan_id))
    assert "top-secret" not in json.dumps(store.assets(scan_id))
    assert "top-secret" not in json.dumps(store.events(scan_id))


def test_ipv6_target_url_is_normalized_and_bracketed():
    from kestrel.scan_service import parse_target_url

    target = parse_target_url("https://[2001:4860:4860::8888]:8443/app")
    assert target.host == "2001:4860:4860::8888"
    assert target.url == "https://[2001:4860:4860::8888]:8443/app"


def test_url_assessment_runs_real_engine_against_controlled_local_site(api_client):
    class SiteHandler(BaseHTTPRequestHandler):
        def _headers(self):
            self.send_header("Content-Security-Policy", "default-src 'self'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Permissions-Policy", "camera=(), microphone=()")

        def do_GET(self):
            body = b"Controlled local assessment target" if self.path == "/assessment" else b""
            self.send_response(200 if body else 404)
            self._headers()
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_OPTIONS(self):
            self.send_response(204)
            self._headers()
            self.send_header("Allow", "GET, HEAD, OPTIONS")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, _format, *_args):
            return

    client, store = api_client
    server = ThreadingHTTPServer(("127.0.0.1", 0), SiteHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        response = client.post(
            "/api/scans",
            json={
                "target_url": f"http://127.0.0.1:{server.server_port}/assessment",
                "authorization_confirmed": True,
                "allow_cidrs": ["127.0.0.1/32"],
                "stages": ["detect"],
            },
            headers=_action_headers(),
        )
        assert response.status_code == 202
        scan_id = response.json()["id"]

        for _ in range(1200):
            status = client.get(f"/api/scans/{scan_id}/status").json()
            if status["status"] in {
                "completed", "partially_completed", "failed", "cancelled",
                "skipped", "unavailable_dependency",
            }:
                break
            time.sleep(0.025)

        assert status["status"] in {"completed", "partially_completed"}, status
        assert status["current_stage"] == "detect"
        assert status["completed_tasks"] == status["total_tasks"] > 0
        assert status["stage_results"]["detect"]["status"] in {
            "completed", "partially_completed",
        }
        assets = client.get(f"/api/scans/{scan_id}/targets").json()
        assert any(
            item["host"] == "127.0.0.1"
            and item["port"] == server.server_port
            and item["scheme"] == "http"
            and item["path"] == "/assessment"
            for item in assets
        )
        events = client.get(f"/api/scans/{scan_id}/events").text
        assert "event: stage_started" in events
        assert "event: stage_completed" in events
        assert f"event: scan_{status['status']}" in events
        assert client.get(f"/api/reports/{scan_id}?fmt=html").status_code == 200
        sarif_response = client.get(f"/api/reports/{scan_id}?fmt=sarif")
        assert sarif_response.status_code == 200
        assert sarif_response.json()["version"] == "2.1.0"
        assert store.findings(scan_id) == []
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_api_scan_cancellation_persists_terminal_state(
    tmp_path, monkeypatch, api_client
):
    from kestrel import scan_service

    client, store = api_client

    async def engine(scan_id, scope, cfg, active_store, stages, log, progress=None):
        active_store.set_scan_status(scan_id, "running")
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            active_store.set_scan_status(scan_id, "cancelled", "Cancelled by user.")
            await progress("scan_cancelled", {"status": "cancelled"})
            raise

    monkeypatch.setattr(scan_service, "run_scan", engine)
    response = client.post(
        "/api/scans",
        json={"scope_file": str(_scope_file(tmp_path)), "stages": ["detect"]},
        headers=_action_headers(),
    )
    scan_id = response.json()["id"]
    for _ in range(100):
        if store.get_scan(scan_id)["status"] == "running":
            break
        time.sleep(0.01)
    assert client.post(
        f"/api/scans/{scan_id}/cancel", json={}, headers=_action_headers()
    ).status_code == 200
    for _ in range(100):
        result = client.get(f"/api/scans/{scan_id}/status").json()
        if result["status"] == "cancelled":
            break
        time.sleep(0.01)
    assert result["status"] == "cancelled"
    assert result["finished"]


def test_api_validates_finding_filter_and_report_format(api_client):
    client, _ = api_client
    assert client.get("/api/findings?severity=unknown").status_code == 422
    assert client.get("/api/reports/../?fmt=pdf").status_code in {404, 422}
    dependencies = client.get("/api/system/dependencies")
    assert dependencies.status_code == 200
    assert "sqlite" in dependencies.json()
    tools = dependencies.json()["tools"]
    assert tools
    httpx = next(tool for tool in tools if tool["name"] == "httpx")
    assert httpx["status"] in {"available", "missing", "incompatible"}
    assert httpx["recommended_version"] == "v1.12.0"
    assert httpx["windows_install"]
