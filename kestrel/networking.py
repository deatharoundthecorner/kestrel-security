from __future__ import annotations

import asyncio
import ssl
from urllib.parse import urljoin

import httpx
import httpcore
from httpcore._backends.anyio import AnyIOBackend

from .scope import Scope


class _ScopedNetworkBackend:
    def __init__(self, scope: Scope):
        self.scope = scope
        self.backend = AnyIOBackend()

    async def connect_tcp(self, host, port, timeout=None, local_address=None,
                          socket_options=None):
        addresses = await self.scope.resolve_addresses(host, port)
        options = tuple(socket_options) if socket_options is not None else None
        pending = {
            asyncio.create_task(self.backend.connect_tcp(
                address, port, timeout=timeout, local_address=local_address,
                socket_options=options,
            ))
            for address in addresses
        }
        last_error = None
        try:
            while pending:
                done, pending = await asyncio.wait(
                    pending, return_when=asyncio.FIRST_COMPLETED
                )
                for task in done:
                    try:
                        stream = task.result()
                    except (OSError, httpcore.ConnectError, httpcore.ConnectTimeout) as exc:
                        last_error = exc
                    else:
                        for waiting in pending:
                            waiting.cancel()
                        await asyncio.gather(*pending, return_exceptions=True)
                        return stream
            if last_error:
                raise last_error
            raise OSError(f"{host} has no connectable in-scope addresses")
        finally:
            for task in pending:
                task.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)

    async def connect_unix_socket(self, path, timeout=None, socket_options=None):
        return await self.backend.connect_unix_socket(
            path, timeout=timeout, socket_options=socket_options
        )

    async def sleep(self, seconds):
        await self.backend.sleep(seconds)


def create_ssl_context(ca_bundle=None) -> ssl.SSLContext:
    if ca_bundle:
        return ssl.create_default_context(cafile=str(ca_bundle))
    return ssl.create_default_context()


def create_scoped_client(scope: Scope, cfg) -> "ScopedClient":
    transport = httpx.AsyncHTTPTransport(
        verify=create_ssl_context(cfg.ca_bundle), retries=0
    )
    # HTTPX does not expose a public DNS resolver hook; pin each connection at
    # httpcore's network backend while preserving the original TLS SNI hostname.
    pool = getattr(transport, "_pool", None)
    if pool is None or not hasattr(pool, "_network_backend"):
        raise RuntimeError("The installed HTTPX transport cannot enforce scoped DNS")
    pool._network_backend = _ScopedNetworkBackend(scope)
    client = httpx.AsyncClient(
        transport=transport, timeout=cfg.request_timeout, follow_redirects=False
    )
    return ScopedClient(client, scope)


class ScopedClient:
    def __init__(self, client: httpx.AsyncClient, scope: Scope, max_redirects: int = 5):
        self._client = client
        self._scope = scope
        self._max_redirects = max_redirects

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        await self.aclose()

    async def aclose(self):
        await self._client.aclose()

    async def get(self, url, **kwargs):
        return await self.request("GET", url, **kwargs)

    async def request(self, method, url, **kwargs):
        kwargs.pop("follow_redirects", None)
        headers = httpx.Headers(kwargs.pop("headers", {}))
        current_url = str(url)
        current_method = method.upper()

        for redirect_count in range(self._max_redirects + 1):
            self._scope.check(current_url)
            response = await self._client.request(
                current_method, current_url, headers=headers, follow_redirects=False,
                **kwargs
            )
            if response.status_code not in {301, 302, 303, 307, 308}:
                return response
            location = response.headers.get("location")
            if not location:
                return response
            if redirect_count >= self._max_redirects:
                await response.aclose()
                raise httpx.TooManyRedirects(
                    "Exceeded the configured redirect limit", request=response.request
                )

            next_url = urljoin(str(response.url), location)
            await response.aclose()
            self._scope.check(next_url)
            if _origin(next_url) != _origin(current_url):
                for name in ("authorization", "proxy-authorization", "cookie"):
                    headers.pop(name, None)
            if response.status_code == 303 or (
                response.status_code in {301, 302} and current_method == "POST"
            ):
                current_method = "GET"
                kwargs.pop("content", None)
                kwargs.pop("data", None)
                kwargs.pop("json", None)
            current_url = next_url
        raise AssertionError("redirect loop exited unexpectedly")


def _origin(url: str) -> tuple[str, str, int | None]:
    parsed = httpx.URL(url)
    return parsed.scheme, parsed.host, parsed.port
