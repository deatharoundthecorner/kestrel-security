from __future__ import annotations

import asyncio
import copy
import ipaddress
import socket
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import trustme
from fastapi.testclient import TestClient

from kestrel.adapters.discover import Ffuf
from kestrel.adapters.exploit import Sqlmap
from kestrel.auth import Session, SessionSet
from kestrel.checks.authz.massassign import MassAssignment
from kestrel.checks.authz.tokens import SessionTokenQuality
from kestrel.checks.authz.unauth import UnauthenticatedAccess
from kestrel.config import Settings
from kestrel.console import KestrelConsole
from kestrel.models import Scan, Target
from kestrel.pipeline import run_scan
from kestrel.scan_service import ScanManager, parse_target_url
from kestrel.scope import Scope
from kestrel.store import Store


def _action_headers():
    return {"X-Kestrel-Action": "confirm"}


@pytest.fixture
def url_api_client(tmp_path, monkeypatch):
    from kestrel import api

    database = Store(tmp_path / "e2e.db")
    config = api.settings.model_copy(update={
        "db_path": tmp_path / "e2e.db",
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
        yield client, database, config


def _start_http_server(handler_cls):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, server.server_address[1]


def _wait_terminal(client: TestClient, scan_id: str, timeout_s: float = 15.0) -> dict:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        status = client.get(f"/api/scans/{scan_id}/status").json()
        if status["status"] not in {"pending", "running"}:
            return status
        time.sleep(0.05)
    raise AssertionError(f"Scan {scan_id} did not finish within {timeout_s}s")


# --- Unit & Regression Tests for Phase 1 Audit Fixes ---


@pytest.mark.asyncio
async def test_mass_assignment_is_skipped_when_intrusive_is_false(tmp_path, monkeypatch):
    called = False

    async def fake_check(self, t, ctx):
        nonlocal called
        called = True
        return []

    monkeypatch.setattr(MassAssignment, "check", fake_check)
    store = Store(tmp_path / "intrusive_guard.db")
    cfg = Settings(_env_file=None, db_path=tmp_path / "intrusive_guard.db",
                   artifacts=tmp_path / "artifacts", intrusive=False,
                   interactsh_server="")
    scope = Scope(
        program="guard",
        allow=["127.0.0.1"],
        cidrs=[ipaddress.ip_network("127.0.0.1/32")],
        auth={"sessions": [{"name": "alice", "level": 1, "headers": {"Cookie": "s=1"}}]},
    )
    scan = Scan(program="guard", stages=["detect"], intrusive=False)
    store.create_scan(scan)
    monkeypatch.setattr("kestrel.pipeline.CHECKS", [])
    await run_scan(
        scan.id, scope, cfg, store, ["detect"], KestrelConsole(quiet=True),
        initial_target=Target(host="127.0.0.1", port=1, scheme="http"),
    )
    assert not called


@pytest.mark.asyncio
async def test_unauthenticated_access_does_not_compare_authed_to_authed():
    class FakeClient:
        async def request(self, *args, **kwargs):
            raise AssertionError("Should not send requests when no anonymous session exists")

    ctx = type("Ctx", (), {
        "sessions": SessionSet([Session("alice", 1, {"Cookie": "a=1"})]),
        "client": FakeClient(),
        "cfg": Settings(_env_file=None),
    })()
    result = await UnauthenticatedAccess().check(Target(host="owned.example"), ctx)
    assert result == []


@pytest.mark.asyncio
async def test_session_token_quality_masks_raw_token_in_evidence():
    ctx = type("Ctx", (), {
        "scan_id": "s1",
        "sessions": SessionSet([Session("alice", 1, {"Cookie": "sid=supersecret123"})]),
    })()
    findings = await SessionTokenQuality().check(Target(host="owned.example"), ctx)
    assert len(findings) == 1
    assert "supersecret123" not in findings[0].evidence
    assert "14 chars" in findings[0].evidence


def test_ffuf_and_sqlmap_cleanup_and_copy_isolation(tmp_path):
    f1 = Ffuf()
    f2 = copy.copy(f1)
    t = Target(host="owned.example")
    ctx = type("Ctx", (), {"sessions": SessionSet([])})()
    f1.build(t, ctx)
    f2.build(t, ctx)
    assert f1._o != f2._o
    p1, p2 = f1._o, f2._o
    f1.cleanup()
    f2.cleanup()
    from pathlib import Path
    assert not Path(p1).exists()
    assert not Path(p2).exists()

    s = Sqlmap()
    s.build(t, ctx)
    d = Path(s._d)
    assert d.is_dir()
    s.cleanup()
    assert not d.exists()


# --- URL Parsing & Validation Matrix ---


@pytest.mark.parametrize("url,expected_host,expected_scheme,expected_port,expected_path", [
    ("http://example.com", "example.com", "http", None, "/"),
    ("https://sub.example.com:8443/app/v1?x=1", "sub.example.com", "https", 8443, "/app/v1?x=1"),
    ("http://127.0.0.1:8080/health", "127.0.0.1", "http", 8080, "/health"),
    ("http://[::1]:9000/", "::1", "http", 9000, "/"),
    ("https://münchen.example/test", "xn--mnchen-3ya.example", "https", None, "/test"),
])
def test_parse_target_url_valid_variants(url, expected_host, expected_scheme, expected_port, expected_path):
    target = parse_target_url(url)
    assert target.host == expected_host
    assert target.scheme == expected_scheme
    assert target.port == expected_port
    assert target.path == expected_path


@pytest.mark.parametrize("bad_url", [
    "ftp://example.com",
    "https://user:pass@example.com/",
    "https://example.com/#frag",
    "not-a-url",
    "https://example.com/ bad",
])
def test_parse_target_url_rejects_invalid(bad_url):
    with pytest.raises(ValueError):
        parse_target_url(bad_url)


# --- End-to-End Local Functional Tests ---


def test_e2e_url_assessment_normal_http_with_headers_cookies_and_reports(url_api_client):
    client, store, _ = url_api_client

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Set-Cookie", "sid=weak123; Path=/")
            self.end_headers()
            self.wfile.write(b"<html><title>Test App</title><body><title>Index of /</title></body></html>")

        def do_OPTIONS(self):
            self.send_response(200)
            self.send_header("Allow", "GET, POST, OPTIONS")
            self.end_headers()

        def log_message(self, *args):
            pass

    server, port = _start_http_server(Handler)
    try:
        resp = client.post(
            "/api/scans",
            json={
                "target_url": f"http://127.0.0.1:{port}/app?ref=1",
                "authorization_confirmed": True,
                "allow_cidrs": ["127.0.0.1/32"],
                "stages": ["probe", "detect"],
            },
            headers=_action_headers(),
        )
        assert resp.status_code == 202
        scan_id = resp.json()["id"]
        status = _wait_terminal(client, scan_id)
        assert status["status"] == "partially_completed"
        assert status["scanner_results"]["http-probe"]["status"] == "completed"
        assert status["scanner_results"]["headers"]["status"] == "completed"
        assert status["scanner_results"]["cookies"]["status"] == "completed"

        events = store.events(scan_id)
        probe_events = [e for e in events if e["type"] == "http_probe"]
        assert len(probe_events) == 1
        assert probe_events[0]["data"]["status_code"] == 200
        assert probe_events[0]["data"]["title"] == "Test App"

        findings = client.get(f"/api/findings?scan={scan_id}").json()
        titles = {f["title"] for f in findings}
        assert "Missing Content-Security-Policy" in titles
        assert "Cookie `sid` missing HttpOnly, SameSite" in titles

        html = client.get(f"/api/reports/{scan_id}?fmt=html")
        sarif = client.get(f"/api/reports/{scan_id}?fmt=sarif")
        assert html.status_code == 200 and "Missing Content-Security-Policy" in html.text
        assert sarif.status_code == 200 and sarif.json()["version"] == "2.1.0"
    finally:
        server.shutdown()
        server.server_close()


def test_e2e_url_assessment_valid_https_and_invalid_tls(tmp_path, monkeypatch):
    ca = trustme.CA()
    cert = ca.issue_cert("127.0.0.1")
    tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    cert.configure_cert(tls_ctx)
    ca_path = tmp_path / "ca.pem"
    ca.cert_pem.write_to_path(ca_path)

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Strict-Transport-Security", "max-age=31536000")
            self.end_headers()
            self.wfile.write(b"ok")

        def do_OPTIONS(self):
            self.send_response(204)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.socket = tls_ctx.wrap_socket(server.socket, server_side=True)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        from kestrel import api

        # 1. Valid HTTPS with trusted CA_BUNDLE
        db_ok = Store(tmp_path / "https_ok.db")
        cfg_ok = api.settings.model_copy(update={
            "db_path": tmp_path / "https_ok.db", "artifacts": tmp_path / "art_ok",
            "ca_bundle": ca_path, "dashboard_token": "", "intrusive": False,
            "interactsh_server": "", "request_timeout": 2,
        })
        monkeypatch.setattr(api, "store", db_ok)
        monkeypatch.setattr(api, "settings", cfg_ok)
        monkeypatch.setattr(api, "manager", ScanManager(db_ok, cfg_ok))
        with TestClient(api.app, client=("127.0.0.1", 54321)) as c:
            r = c.post("/api/scans", json={
                "target_url": f"https://127.0.0.1:{port}/",
                "authorization_confirmed": True,
                "allow_cidrs": ["127.0.0.1/32"],
                "stages": ["probe", "detect"],
            }, headers=_action_headers())
            assert r.status_code == 202
            sid = r.json()["id"]
            st = _wait_terminal(c, sid)
            assert st["scanner_results"]["http-probe"]["status"] == "completed"
            assert st["scanner_results"]["tls"]["status"] == "completed"
            assert not any("Untrusted TLS" in f["title"] for f in c.get(f"/api/findings?scan={sid}").json())

        # 2. Invalid/untrusted TLS without CA_BUNDLE
        db_bad = Store(tmp_path / "https_bad.db")
        cfg_bad = cfg_ok.model_copy(update={"db_path": tmp_path / "https_bad.db", "ca_bundle": None})
        monkeypatch.setattr(api, "store", db_bad)
        monkeypatch.setattr(api, "settings", cfg_bad)
        monkeypatch.setattr(api, "manager", ScanManager(db_bad, cfg_bad))
        with TestClient(api.app, client=("127.0.0.1", 54321)) as c:
            r = c.post("/api/scans", json={
                "target_url": f"https://127.0.0.1:{port}/",
                "authorization_confirmed": True,
                "allow_cidrs": ["127.0.0.1/32"],
                "stages": ["probe", "detect"],
            }, headers=_action_headers())
            sid = r.json()["id"]
            st = _wait_terminal(c, sid)
            assert st["scanner_results"]["http-probe"]["status"] == "failed"
            findings = c.get(f"/api/findings?scan={sid}").json()
            assert any("Untrusted TLS" in f["title"] or "TLS certificate" in f["title"] for f in findings)
    finally:
        server.shutdown()
        server.server_close()


def test_e2e_unavailable_port_and_slow_server_and_http_errors(url_api_client):
    client, store, _ = url_api_client

    # 1. Unavailable port (connection refused)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        closed_port = sock.getsockname()[1]

    r = client.post("/api/scans", json={
        "target_url": f"http://127.0.0.1:{closed_port}/",
        "authorization_confirmed": True,
        "allow_cidrs": ["127.0.0.1/32"],
        "stages": ["probe"],
    }, headers=_action_headers())
    assert r.status_code == 202
    st = _wait_terminal(client, r.json()["id"])
    assert st["status"] == "failed"
    assert st["scanner_results"]["http-probe"]["status"] == "failed"
    assert st["error"]

    # 2. HTTP 429 / 403 / 500 handling
    class ErrorHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            code = 429 if "limit" in self.path else 500
            self.send_response(code)
            self.end_headers()
            self.wfile.write(b"error")

        def do_OPTIONS(self):
            self.send_response(403)
            self.end_headers()

        def log_message(self, *args):
            pass

    err_srv, err_port = _start_http_server(ErrorHandler)
    try:
        r2 = client.post("/api/scans", json={
            "target_url": f"http://127.0.0.1:{err_port}/limit",
            "authorization_confirmed": True,
            "allow_cidrs": ["127.0.0.1/32"],
            "stages": ["probe"],
        }, headers=_action_headers())
        sid2 = r2.json()["id"]
        st2 = _wait_terminal(client, sid2)
        assert st2["scanner_results"]["http-probe"]["status"] == "completed"
        probe_ev = [e for e in store.events(sid2) if e["type"] == "http_probe"][0]
        assert probe_ev["data"]["status_code"] == 429
    finally:
        err_srv.shutdown()
        err_srv.server_close()

    # 3. Slow server timeout (request_timeout=2)
    class SlowHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            time.sleep(3.0)
            try:
                self.send_response(200)
                self.end_headers()
            except OSError:
                pass

        def log_message(self, *args):
            pass

    slow_srv, slow_port = _start_http_server(SlowHandler)
    try:
        r3 = client.post("/api/scans", json={
            "target_url": f"http://127.0.0.1:{slow_port}/",
            "authorization_confirmed": True,
            "allow_cidrs": ["127.0.0.1/32"],
            "stages": ["probe"],
        }, headers=_action_headers())
        st3 = _wait_terminal(client, r3.json()["id"])
        assert st3["scanner_results"]["http-probe"]["status"] == "failed"
        assert st3["scanner_results"]["http-probe"]["error"]
    finally:
        slow_srv.shutdown()
        slow_srv.server_close()


def test_e2e_redirects_in_scope_and_out_of_scope(url_api_client):
    client, store, _ = url_api_client

    class RedirectHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/in-scope":
                self.send_response(302)
                self.send_header("Location", "/final")
                self.end_headers()
            elif self.path == "/out-of-scope":
                self.send_response(302)
                self.send_header("Location", "https://outside.example/steal")
                self.end_headers()
            else:
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"arrived")

        def log_message(self, *args):
            pass

    srv, port = _start_http_server(RedirectHandler)
    try:
        r_in = client.post("/api/scans", json={
            "target_url": f"http://127.0.0.1:{port}/in-scope",
            "authorization_confirmed": True,
            "allow_cidrs": ["127.0.0.1/32"],
            "stages": ["probe"],
        }, headers=_action_headers())
        sid_in = r_in.json()["id"]
        st_in = _wait_terminal(client, sid_in)
        assert st_in["scanner_results"]["http-probe"]["status"] == "completed"
        assert any(a["path"] == "/final" for a in store.assets(sid_in))

        r_out = client.post("/api/scans", json={
            "target_url": f"http://127.0.0.1:{port}/out-of-scope",
            "authorization_confirmed": True,
            "allow_cidrs": ["127.0.0.1/32"],
            "stages": ["probe"],
        }, headers=_action_headers())
        sid_out = r_out.json()["id"]
        st_out = _wait_terminal(client, sid_out)
        assert st_out["scanner_results"]["http-probe"]["status"] == "failed"
        assert "outside.example" in st_out["scanner_results"]["http-probe"]["error"]
    finally:
        srv.shutdown()
        srv.server_close()


def test_e2e_scan_cancellation(url_api_client):
    client, _, _ = url_api_client

    class VerySlowHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            time.sleep(5.0)

        def log_message(self, *args):
            pass

    srv, port = _start_http_server(VerySlowHandler)
    try:
        r = client.post("/api/scans", json={
            "target_url": f"http://127.0.0.1:{port}/",
            "authorization_confirmed": True,
            "allow_cidrs": ["127.0.0.1/32"],
            "stages": ["probe"],
        }, headers=_action_headers())
        sid = r.json()["id"]
        time.sleep(0.15)
        cancel_resp = client.post(f"/api/scans/{sid}/cancel", json={}, headers=_action_headers())
        assert cancel_resp.status_code == 200
        st = _wait_terminal(client, sid)
        assert st["status"] == "cancelled"
    finally:
        srv.shutdown()
        srv.server_close()


def test_exposed_artifacts_ignores_html_soft_404_and_detects_real_artifacts(url_api_client):
    client, _, _ = url_api_client

    class Soft404Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/.env":
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(b"APP_ENV=production\nDEBUG=false\n")
            elif self.path == "/swagger.json":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"openapi":"3.0.0","paths":{"/health":{}}}')
            else:
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b"<!doctype html><html><body>Not Found Catch-All</body></html>")

        def do_OPTIONS(self):
            self.send_response(204)
            self.end_headers()

        def log_message(self, *args):
            pass

    srv, port = _start_http_server(Soft404Handler)
    try:
        r = client.post("/api/scans", json={
            "target_url": f"http://127.0.0.1:{port}/",
            "authorization_confirmed": True,
            "allow_cidrs": ["127.0.0.1/32"],
            "stages": ["detect"],
        }, headers=_action_headers())
        sid = r.json()["id"]
        _wait_terminal(client, sid)
        exposed = [
            f for f in client.get(f"/api/findings?scan={sid}").json()
            if f["source"] == "exposed"
        ]
        titles = {f["title"] for f in exposed}
        assert titles == {"Exposed `.env`", "Exposed `swagger.json`"}
    finally:
        srv.shutdown()
        srv.server_close()

