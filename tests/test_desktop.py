from __future__ import annotations

import time

import httpx
import pytest


def test_desktop_embedded_service_starts_and_serves_dashboard():
    pytest.importorskip("PySide6")
    from kestrel.desktop import DashboardServer

    server = DashboardServer()
    server.start()
    try:
        deadline = time.monotonic() + 15
        while server.port is None and server.isRunning() and time.monotonic() < deadline:
            time.sleep(0.025)
        assert server.port is not None
        response = httpx.get(f"http://127.0.0.1:{server.port}/", timeout=5)
        assert response.status_code == 200
        assert "Kestrel" in response.text
    finally:
        server.stop()
