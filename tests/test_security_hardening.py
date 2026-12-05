from __future__ import annotations

import asyncio
import ipaddress
import json
import ssl
import sys

import httpx
import httpcore
import pytest
import trustme
from rich.console import Console

from kestrel.adapters.recon import Subfinder
from kestrel.checks.tls import TlsAudit
from kestrel.config import Settings
from kestrel.credentials import credential_reference, resolve_secret
from kestrel.models import Scan, Target
from kestrel.networking import ScopedClient, _ScopedNetworkBackend, create_scoped_client
from kestrel.processes import communicate, spawn
from kestrel.redaction import redact, redact_argv, redact_text
from kestrel.scope import OutOfScope, Scope
from kestrel.store import Store


@pytest.mark.asyncio
async def test_redirect_to_out_of_scope_host_is_blocked():
    requested = []

    async def handler(request):
        requested.append(str(request.url))
        return httpx.Response(302, headers={"location": "https://outside.test/"},
                              request=request)

    scope = Scope(allow=["owned.test"])
    raw_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    client = ScopedClient(raw_client, scope)
    try:
        with pytest.raises(OutOfScope):
            await client.get("https://owned.test/start")
    finally:
        await client.aclose()
    assert requested == ["https://owned.test/start"]


def test_dashboard_is_local_only_and_api_token_is_enforced(monkeypatch):
    from fastapi.testclient import TestClient

    from kestrel import api

    monkeypatch.setattr(api.settings, "dashboard_token", "local-secret")
    remote = TestClient(api.app, client=("192.0.2.1", 12345))
    assert remote.get("/api/scans").status_code == 403

    local = TestClient(api.app, client=("127.0.0.1", 12345))
    assert local.get("/api/scans").status_code == 401
    response = local.get("/api/scans", headers={"Authorization": "Bearer local-secret"})
    assert response.status_code == 200
    assert local.post(
        "/api/scans", json={}, headers={"Authorization": "Bearer local-secret"}
    ).status_code == 422


def test_discovered_out_of_scope_subdomain_is_discarded():
    class Context:
        scope = Scope(allow=["*.owned.test"])

    targets = Subfinder().parse(
        json.dumps({"host": "attacker.test"}) + "\n"
        + json.dumps({"host": "api.owned.test"}),
        Target(host="api.owned.test"),
        Context(),
    )
    assert [target.host for target in targets] == ["api.owned.test"]


def test_redaction_masks_headers_bearers_jwts_and_query_secrets():
    token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature"
    text = redact_text(
        f"Authorization: Bearer {token}\nCookie: session=private\n"
        "https://owned.test/path?access_token=secret"
    )
    assert token not in text
    assert "private" not in text
    assert "access_token=secret" not in text
    assert "user:password@" not in redact_text("https://user:password@owned.test/")
    assert redact({"Cookie": "session=private"})["Cookie"] == "[REDACTED]"
    assert redact_argv(["sqlmap", "--cookie", "session=private"])[2] == "[REDACTED]"


def test_keyring_references_resolve_using_os_vault(monkeypatch):
    import keyring

    import kestrel.credentials as credentials

    secure_backend = type(
        "FakeWindowsVault", (), {"__module__": "keyring.backends.Windows"}
    )
    monkeypatch.setattr(credentials.platform, "system", lambda: "Windows")
    monkeypatch.setattr(keyring, "get_keyring", lambda: secure_backend())
    monkeypatch.setattr(keyring, "get_password", lambda service, account: "vault-secret")
    assert credential_reference("assessment", "operator") == (
        "keyring://assessment/operator"
    )
    assert resolve_secret("keyring://assessment/operator") == "vault-secret"


def test_empty_ca_bundle_setting_is_unset(tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text("KESTREL_CA_BUNDLE=\n", encoding="utf-8")
    cfg = Settings(_env_file=env_file, db_path=tmp_path / "db.sqlite")
    assert cfg.ca_bundle is None


@pytest.mark.asyncio
async def test_scoped_backend_connects_to_resolved_ip(monkeypatch):
    scope = Scope(allow=["owned.test"])

    async def resolve(host, port):
        assert host == "owned.test"
        assert port == 443
        return ["203.0.113.9"]

    class Backend:
        async def connect_tcp(self, host, port, **kwargs):
            return host, port

    monkeypatch.setattr(scope, "resolve_addresses", resolve)
    backend = _ScopedNetworkBackend(scope)
    backend.backend = Backend()
    assert await backend.connect_tcp("owned.test", 443) == ("203.0.113.9", 443)


@pytest.mark.asyncio
async def test_scoped_backend_falls_back_across_validated_addresses(monkeypatch):
    scope = Scope(allow=["owned.test"])

    async def resolve(host, port):
        return ["203.0.113.9", "203.0.113.10"]

    class Backend:
        def __init__(self):
            self.attempted = []

        async def connect_tcp(self, host, port, **kwargs):
            self.attempted.append(host)
            if host.endswith(".9"):
                raise httpcore.ConnectError("unreachable")
            return host, port

    monkeypatch.setattr(scope, "resolve_addresses", resolve)
    backend = _ScopedNetworkBackend(scope)
    backend.backend = Backend()
    assert await backend.connect_tcp("owned.test", 443) == ("203.0.113.10", 443)
    assert backend.backend.attempted == ["203.0.113.9", "203.0.113.10"]


def test_html_report_escapes_untrusted_finding_content():
    from kestrel.report import render

    html = render(
        "<script>alert(1)</script>", "scan1",
        [{"title": "<script>alert(2)</script>", "severity": "high",
          "host": "owned.test", "url": None, "score": 1, "description": "",
          "evidence": "", "remediation": "", "template_id": None}],
        {"total": 1}, "now",
    )
    assert "<script>" not in html
    assert "&lt;script&gt;" in html


def test_html_and_sarif_reports_mask_session_secrets():
    from kestrel.report import render, sarif

    secret_finding = {
        "title": "Leaked session", "severity": "high", "host": "owned.test",
        "url": "https://owned.test/?access_token=secret-value", "score": 5,
        "description": "Authorization: Bearer session-secret",
        "evidence": "Cookie: session=session-secret", "remediation": "Rotate it.",
        "template_id": "test",
    }
    html = render("test", "scan1", [secret_finding], {"total": 1}, "now")
    sarif_report = sarif([secret_finding])
    for output in (html, sarif_report):
        assert "secret-value" not in output
        assert "session-secret" not in output


@pytest.mark.asyncio
async def test_failed_pipeline_is_not_marked_completed(tmp_path):
    cfg = Settings(
        db_path=tmp_path / "scan.db", artifacts=tmp_path / "artifacts",
        interactsh_server="",
    )
    store = Store(cfg.db_path)
    scan = Scan(program="test", scope_file="scope.yaml")
    store.create_scan(scan)
    with pytest.raises(ValueError, match="no allowed assessment or recon"):
        from kestrel.pipeline import run_scan

        await run_scan(scan.id, Scope(), cfg, store, ["detect"], Console())
    record = store.get_scan(scan.id)
    assert record["status"] == "failed"
    assert "no allowed assessment or recon" in record["error"]
    assert record["status"] != "completed"


@pytest.mark.asyncio
async def test_setup_failure_records_failed_status(tmp_path):
    artifact_path = tmp_path / "not-a-directory"
    artifact_path.write_text("block mkdir", encoding="utf-8")
    cfg = Settings(
        db_path=tmp_path / "scan.db", artifacts=artifact_path,
        interactsh_server="",
    )
    store = Store(cfg.db_path)
    scan = Scan(program="test", scope_file="scope.yaml")
    store.create_scan(scan)
    from kestrel.pipeline import run_scan

    with pytest.raises(OSError):
        await run_scan(scan.id, Scope(allow=["owned.test"]), cfg, store, [], Console())
    assert store.get_scan(scan.id)["status"] == "failed"


@pytest.mark.asyncio
async def test_pipeline_without_selected_stages_is_skipped(tmp_path):
    cfg = Settings(
        db_path=tmp_path / "scan.db", artifacts=tmp_path / "artifacts",
        interactsh_server="", dry_run=True,
    )
    store = Store(cfg.db_path)
    scan = Scan(program="test", scope_file="scope.yaml")
    store.create_scan(scan)
    from kestrel.pipeline import run_scan

    await run_scan(scan.id, Scope(allow=["owned.test"]), cfg, store, [], Console())
    record = store.get_scan(scan.id)
    assert record["status"] == "skipped"
    assert record["finished"]


@pytest.mark.asyncio
async def test_cancelled_pipeline_records_cancelled_status(tmp_path, monkeypatch):
    import kestrel.pipeline as pipeline

    cfg = Settings(
        db_path=tmp_path / "scan.db", artifacts=tmp_path / "artifacts",
        interactsh_server="", request_timeout=1,
    )
    store = Store(cfg.db_path)
    scan = Scan(program="test", scope_file="scope.yaml")
    store.create_scan(scan)
    scope = Scope(allow=["owned.test"])

    async def resolved(host, port):
        return ["203.0.113.12"]

    monkeypatch.setattr(scope, "resolve_addresses", resolved)

    class SlowAdapter:
        name = "slow"
        intrusive = False
        internal = True

        async def run(self, target, ctx):
            await asyncio.Event().wait()

    monkeypatch.setattr(pipeline, "for_stage", lambda stage, intrusive: [SlowAdapter()])
    task = asyncio.create_task(
        pipeline.run_scan(scan.id, scope, cfg, store, ["recon"], Console())
    )
    for _ in range(50):
        if store.get_scan(scan.id)["status"] == "running":
            break
        await asyncio.sleep(0.01)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    record = store.get_scan(scan.id)
    assert record["status"] == "cancelled"
    assert record["finished"]


@pytest.mark.asyncio
async def test_failed_adapter_is_reported_in_stage_and_scan_status(tmp_path, monkeypatch):
    import kestrel.pipeline as pipeline
    from kestrel.models import Stage

    cfg = Settings(
        db_path=tmp_path / "scan.db", artifacts=tmp_path / "artifacts",
        interactsh_server="",
    )
    store = Store(cfg.db_path)
    scan = Scan(program="test", scope_file="scope.yaml")
    store.create_scan(scan)
    scope = Scope(allow=["owned.test"])

    async def resolved(host, port):
        return ["203.0.113.12"]

    monkeypatch.setattr(scope, "resolve_addresses", resolved)

    class BrokenAdapter:
        name = "broken"
        stage = Stage.RECON
        intrusive = False
        internal = True

        async def run(self, _target, _ctx):
            raise RuntimeError("controlled adapter failure")

    monkeypatch.setattr(pipeline, "for_stage", lambda _stage, _intrusive: [BrokenAdapter()])
    from kestrel.console import KestrelConsole

    await pipeline.run_scan(
        scan.id, scope, cfg, store, ["recon"],
        KestrelConsole(store, scan.id, quiet=True),
    )

    record = store.get_scan(scan.id)
    assert record["status"] == "failed"
    assert "controlled adapter failure" in record["error"]
    assert '"status":"failed"' in record["stage_results_json"]
    assert '"broken"' in record["scanner_results_json"]


@pytest.mark.asyncio
async def test_subprocess_timeout_terminates_process():
    proc = await spawn([sys.executable, "-c", "import time; time.sleep(30)"])
    with pytest.raises(asyncio.TimeoutError):
        await communicate(proc, 0.05)
    assert proc.returncode is not None


@pytest.mark.asyncio
async def test_subprocess_cancellation_terminates_process():
    proc = await spawn([sys.executable, "-c", "import time; time.sleep(30)"])
    task = asyncio.create_task(communicate(proc, 30))
    await asyncio.sleep(0.05)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert proc.returncode is not None


@pytest.mark.asyncio
async def test_poc_executor_rejects_shell_syntax():
    from kestrel.poc import PocWriter

    cfg = Settings(db_path="kestrel.db", artifacts="artifacts")
    code, message = await PocWriter(cfg).execute(
        "curl -sS https://owned.test/; whoami", Scope(allow=["owned.test"])
    )
    assert code == 1
    assert "unsupported curl option" in message


@pytest.mark.asyncio
async def test_invalid_tls_certificate_is_reported(tmp_path):
    ca = trustme.CA()
    cert = ca.issue_cert("localhost")
    tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    cert.configure_cert(tls_context)

    async def close_connection(reader, writer):
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
        await writer.drain()
        writer.close()
        try:
            await writer.wait_closed()
        except (ConnectionError, ssl.SSLError):
            pass

    server = await asyncio.start_server(close_connection, "127.0.0.1", 0, ssl=tls_context)
    port = server.sockets[0].getsockname()[1]
    ca_path = tmp_path / "test-ca.pem"
    ca.cert_pem.write_to_path(ca_path)
    try:
        invalid = await asyncio.to_thread(
            TlsAudit._cert, "localhost", port, "127.0.0.1", None
        )
        assert "validation_error" in invalid

        valid = await asyncio.to_thread(
            TlsAudit._cert, "localhost", port, "127.0.0.1", ca_path
        )
        assert "validation_error" not in valid
        assert valid.get("subjectAltName")

        scope = Scope(
            allow=["localhost"],
            cidrs=[
                ipaddress.ip_network("127.0.0.0/8"),
                ipaddress.ip_network("::1/128"),
            ],
        )
        cfg = Settings(
            db_path=tmp_path / "tls.db", artifacts=tmp_path / "artifacts",
            ca_bundle=None, request_timeout=2,
        )
        async with create_scoped_client(scope, cfg) as client:
            with pytest.raises(httpx.TransportError):
                await client.get(f"https://localhost:{port}/")

        cfg.ca_bundle = ca_path
        async with create_scoped_client(scope, cfg) as client:
            response = await client.get(f"https://localhost:{port}/")
            assert response.status_code == 200
    finally:
        server.close()
        await server.wait_closed()
