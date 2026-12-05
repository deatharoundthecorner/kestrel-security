from __future__ import annotations

import asyncio
import socket
import ssl
import warnings
from datetime import datetime, timezone

from .base import HttpCheck


class TlsAudit(HttpCheck):
    name = "tls"

    async def check(self, t, ctx):
        if t.scheme != "https":
            await ctx.emit("tls_status", {
                "applicable": False,
                "status": "Not applicable (HTTP)",
            })
            return []
        addresses = await ctx.scope.resolve_addresses(t.host, t.port or 443)
        address = addresses[0]
        loop = asyncio.get_running_loop()
        cert = await loop.run_in_executor(
            None, self._cert, t.host, t.port or 443, address, ctx.cfg.ca_bundle
        )
        out = []
        tls_summary = "Valid"
        if cert.get("validation_error"):
            reason = cert["validation_error"]
            tls_summary = f"Invalid ({reason[:120]})"
            title, description = {
                10: ("Expired TLS certificate", "The server certificate has expired."),
                62: ("TLS hostname mismatch", "The certificate does not match the target hostname."),
                18: ("Untrusted TLS certificate", "The certificate is self-signed."),
            }.get(
                cert.get("verify_code"),
                ("TLS certificate validation failed",
                 "The certificate chain or hostname did not validate."),
            )
            out.append(self.finding(
                ctx, t, title=title, severity="high", description=description,
                evidence=reason[:400], remediation="Install a valid certificate for this hostname.",
                confidence=0.99,
            ))
        exp = cert.get("notAfter")
        if exp:
            expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(exp), timezone.utc)
            days = (expires - datetime.now(timezone.utc)).days
            if days < 0:
                out.append(self.finding(ctx, t, title="Expired TLS certificate",
                                        severity="high", description=f"Expired {abs(days)}d ago.",
                                        evidence=expires.isoformat(), remediation="Renew.",
                                        confidence=0.99))
            elif days < 14:
                out.append(self.finding(ctx, t, title=f"Certificate expires in {days}d",
                                        severity="medium", description="Near expiry.",
                                        evidence=expires.isoformat(), remediation="Renew.",
                                        confidence=0.95))
        weak = await loop.run_in_executor(None, self._weak, t.host, t.port or 443, address)
        if weak:
            out.append(self.finding(ctx, t, title=f"Legacy TLS accepted ({weak})",
                                    severity="medium", description=f"Negotiates {weak}.",
                                    evidence=weak, remediation="Disable TLS 1.0/1.1.",
                                    confidence=0.85))
        await ctx.emit("tls_status", {
            "applicable": True,
            "status": tls_summary,
            "weak_protocol": weak,
        })
        return out

    @staticmethod
    def _cert(host, port, address=None, ca_bundle=None):
        context = ssl.create_default_context(cafile=str(ca_bundle) if ca_bundle else None)
        try:
            with socket.create_connection((address or host, port), timeout=10) as raw:
                with context.wrap_socket(raw, server_hostname=host) as connection:
                    return connection.getpeercert()
        except ssl.SSLCertVerificationError as exc:
            return {
                "validation_error": exc.verify_message or str(exc),
                "verify_code": exc.verify_code,
            }

    @staticmethod
    def _weak(host, port, address=None):
        for name, v in (("TLSv1.0", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1)):
            c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            # Verification is disabled only to negotiate a legacy protocol version.
            c.check_hostname = False
            c.verify_mode = ssl.CERT_NONE
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", DeprecationWarning)
                    c.minimum_version = v
                    c.maximum_version = v
                with socket.create_connection((address or host, port), 10) as raw:
                    with c.wrap_socket(raw, server_hostname=host):
                        return name
            except (OSError, ssl.SSLError, ValueError):
                pass
        return None
