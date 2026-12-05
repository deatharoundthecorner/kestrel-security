from __future__ import annotations

import ipaddress
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from fastapi.testclient import TestClient

from kestrel.checks.authz.jwt import forge
from kestrel.config import Settings
from kestrel.console import KestrelConsole
from kestrel.models import Scan, Target
from kestrel.pipeline import run_scan
from kestrel.scan_service import ScanManager
from kestrel.scope import Scope
from kestrel.store import Store


def test_capabilities_endpoint_reflects_server_gating(tmp_path, monkeypatch):
    from kestrel import api

    database = Store(tmp_path / "caps.db")
    cfg_safe = api.settings.model_copy(update={
        "db_path": tmp_path / "caps.db",
        "artifacts": tmp_path / "artifacts",
        "dashboard_token": "",
        "intrusive": False,
        "sqlmap_path": None,
        "dalfox_path": None,
    })
    monkeypatch.setattr(api, "store", database)
    monkeypatch.setattr(api, "settings", cfg_safe)
    monkeypatch.setattr(api, "manager", ScanManager(database, cfg_safe))

    with TestClient(api.app, client=("127.0.0.1", 54321)) as client:
        caps = client.get("/api/system/capabilities").json()
        assert caps["intrusive_mode"]["enabled"] is False
        assert "KESTREL_INTRUSIVE=true" in caps["intrusive_mode"]["reason"]
        assert caps["exploit_stage"]["enabled"] is False
        assert caps["authenticated_authz"]["url_mode_supported"] is False
        assert caps["authenticated_authz"]["scope_file_supported"] is True

    cfg_intrusive = cfg_safe.model_copy(update={"intrusive": True})
    monkeypatch.setattr(api, "settings", cfg_intrusive)
    with TestClient(api.app, client=("127.0.0.1", 54321)) as client:
        caps = client.get("/api/system/capabilities").json()
        assert caps["intrusive_mode"]["enabled"] is True


@pytest.mark.asyncio
async def test_authenticated_authz_e2e_with_synthetic_accounts(tmp_path, monkeypatch):
    weak_jwt = forge({"sub": "alice", "role": "user"}, secret="secret")
    patch_seen = False

    class AuthzAppHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/api/orders/1001":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"order_id":1001,"owner":"alice","total":42.50}')
                return
            if self.path == "/api/orders/1002":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"order_id":1002,"owner":"bob","total":99.00}')
                return
            if self.path == "/admin":
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b"<html><body><h1>Admin Console</h1>" + b"x" * 240 + b"</body></html>")
                return
            if self.path == "/api/me":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"user":"alice","role":"user"}')
                return
            self.send_response(404)
            self.end_headers()

        def do_PATCH(self):
            nonlocal patch_seen
            patch_seen = True
            length = int(self.headers.get("Content-Length") or 0)
            if length:
                self.rfile.read(length)
            body = b'{"user":"alice","role":"admin"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), AuthzAppHandler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    try:
        store = Store(tmp_path / "authz.db")
        scope = Scope(
            program="authz-e2e",
            allow=["127.0.0.1"],
            cidrs=[ipaddress.ip_network("127.0.0.1/32")],
            auth={
                "sessions": [
                    {"name": "anon", "level": 0},
                    {
                        "name": "alice",
                        "level": 1,
                        "headers": {
                            "Cookie": "sid=12345",
                            "Authorization": f"Bearer {weak_jwt}",
                        },
                    },
                    {"name": "bob", "level": 1, "headers": {"Cookie": "sid=67890"}},
                ]
            },
        )
        monkeypatch.setattr("kestrel.pipeline.CHECKS", [])

        # 1. Non-intrusive AuthZ scan: MassAssignment must NOT run
        cfg_safe = Settings(
            _env_file=None,
            db_path=tmp_path / "authz.db",
            artifacts=tmp_path / "artifacts",
            intrusive=False,
            interactsh_server="",
        )
        scan_safe = Scan(program="authz-e2e", stages=["detect"], intrusive=False)
        store.create_scan(scan_safe)
        await run_scan(
            scan_safe.id, scope, cfg_safe, store, ["detect"], KestrelConsole(quiet=True),
            initial_target=Target(host="127.0.0.1", port=port, scheme="http", path="/api/orders/1001"),
        )
        assert not patch_seen
        findings_safe = store.findings(scan_safe.id)
        sources = {f["source"] for f in findings_safe}
        assert {"authz-unauth", "authz-idor", "authz-enum", "authz-privesc", "authz-jwt", "authz-tokens"} <= sources
        assert "authz-massassign" not in sources
        serialized = json.dumps(findings_safe)
        assert weak_jwt not in serialized
        assert "12345" not in serialized

        # 2. Intrusive AuthZ scan: MassAssignment DOES run
        cfg_intrusive = cfg_safe.model_copy(update={"intrusive": True})
        scan_intrusive = Scan(program="authz-e2e", stages=["detect"], intrusive=True)
        store.create_scan(scan_intrusive)
        await run_scan(
            scan_intrusive.id, scope, cfg_intrusive, store, ["detect"], KestrelConsole(quiet=True),
            initial_target=Target(host="127.0.0.1", port=port, scheme="http", path="/api/orders/1001"),
        )
        assert patch_seen
        assert any(f["source"] == "authz-massassign" for f in store.findings(scan_intrusive.id))
    finally:
        srv.shutdown()
        srv.server_close()


def test_auth_profile_management_and_authenticated_assessment_e2e(tmp_path, monkeypatch):
    import time
    from kestrel import api, credentials

    vault = {}

    def fake_store(service, account, secret):
        vault[(service, account)] = secret

    def fake_resolve(value):
        if value.startswith("keyring://"):
            rest = value[len("keyring://"):]
            svc, acct = rest.split("/", 1)
            return vault[(svc, acct)]
        return value

    def fake_delete(service, account):
        vault.pop((service, account), None)

    monkeypatch.setattr(api, "store_credential", fake_store)
    monkeypatch.setattr(api, "delete_credential", fake_delete)
    monkeypatch.setattr(credentials, "resolve_secret", fake_resolve)
    monkeypatch.setattr("kestrel.auth.resolve_secrets", lambda v: fake_resolve(v) if isinstance(v, str) else {k: fake_resolve(val) for k, val in v.items()})

    database = Store(tmp_path / "profiles.db")
    cfg = api.settings.model_copy(update={
        "db_path": tmp_path / "profiles.db",
        "artifacts": tmp_path / "artifacts",
        "dashboard_token": "",
        "intrusive": False,
        "interactsh_server": "",
        "global_rps": 50.0,
        "per_host_rps": 50.0,
    })
    monkeypatch.setattr(api, "store", database)
    monkeypatch.setattr(api, "settings", cfg)
    monkeypatch.setattr(api, "manager", ScanManager(database, cfg))

    class LocalAuthApp(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/api/orders/1001":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"order":1001,"owner":"alice"}')
                return
            self.send_response(404)
            self.end_headers()

        def do_OPTIONS(self):
            self.send_response(204)
            self.end_headers()

        def log_message(self, *args):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), LocalAuthApp)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    headers = {"X-Kestrel-Action": "confirm"}

    try:
        with TestClient(api.app, client=("127.0.0.1", 54321)) as client:
            # Validation: missing authenticated role fails with 422
            bad = client.post("/api/auth-profiles", json={
                "name": "bad-profile",
                "allow": ["127.0.0.1"],
                "sessions": [{"name": "anon", "level": 0}],
            }, headers=headers)
            assert bad.status_code == 422

            # Create valid profile; raw secret must go to vault, NOT SQLite or API response
            created = client.post("/api/auth-profiles", json={
                "name": "local-rbac-profile",
                "allow": ["127.0.0.1"],
                "allow_cidrs": ["127.0.0.1/32"],
                "sessions": [
                    {"name": "anon", "level": 0, "header_name": ""},
                    {"name": "alice", "level": 1, "header_name": "Cookie", "secret": "sid=vaultonly999"},
                ],
            }, headers=headers)
            assert created.status_code == 201
            pid = created.json()["id"]
            assert "vaultonly999" not in created.text
            assert "vaultonly999" not in json.dumps(database.auth_profiles())
            assert any(val == "sid=vaultonly999" for val in vault.values())

            # Capabilities now reflects profile availability
            caps = client.get("/api/system/capabilities").json()
            assert caps["authenticated_authz"]["url_mode_supported"] is True
            assert caps["authenticated_authz"]["profiles_count"] == 1

            # Launch authenticated assessment using the profile
            scan_resp = client.post("/api/scans", json={
                "assessment_name": "Auth Profile E2E",
                "target_url": f"http://127.0.0.1:{port}/api/orders/1001",
                "assessment_mode": "authenticated",
                "auth_profile_id": pid,
                "authorization_confirmed": True,
                "stages": ["probe", "detect"],
            }, headers=headers)
            assert scan_resp.status_code == 202
            sid = scan_resp.json()["id"]
            for _ in range(150):
                st = client.get(f"/api/scans/{sid}/status").json()
                if st["status"] not in {"pending", "running"}:
                    break
                time.sleep(0.05)
            assert st["status"] == "completed"
            findings = client.get(f"/api/findings?scan={sid}").json()
            assert any(f["source"] == "authz-unauth" for f in findings)
            assert "vaultonly999" not in json.dumps(findings)

            # Delete profile and confirm vault cleanup
            deleted = client.delete(
                f"/api/auth-profiles/{pid}",
                headers={**headers, "Content-Type": "application/json"},
            )
            assert deleted.status_code == 200
            assert vault == {}
    finally:
        srv.shutdown()
        srv.server_close()


def test_auth_profile_endpoints_enforce_local_token_and_cors_protection(tmp_path, monkeypatch):
    from kestrel import api

    database = Store(tmp_path / "sec_profiles.db")
    cfg = api.settings.model_copy(update={
        "db_path": tmp_path / "sec_profiles.db",
        "artifacts": tmp_path / "artifacts",
        "dashboard_token": "strong-local-token",
    })
    monkeypatch.setattr(api, "store", database)
    monkeypatch.setattr(api, "settings", cfg)
    monkeypatch.setattr(api, "manager", ScanManager(database, cfg))

    with TestClient(api.app, client=("127.0.0.1", 54321)) as client:
        # Missing bearer token -> 401
        assert client.get("/api/auth-profiles").status_code == 401

        auth_headers = {"Authorization": "Bearer strong-local-token"}
        valid_payload = {
            "name": "xorigin",
            "allow": ["127.0.0.1"],
            "sessions": [{"name": "alice", "level": 1, "header_name": "Cookie", "secret": "a=1"}],
        }
        # Missing X-Kestrel-Action -> 403
        assert client.post("/api/auth-profiles", json=valid_payload, headers=auth_headers).status_code == 403

        # Cross-origin write -> 403
        cross_origin = client.post(
            "/api/auth-profiles",
            json=valid_payload,
            headers={**auth_headers, "X-Kestrel-Action": "confirm", "Origin": "https://evil.example"},
        )
        assert cross_origin.status_code == 403
