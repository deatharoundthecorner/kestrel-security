from __future__ import annotations

from .base import HttpCheck

REQ = {
    "content-security-policy": ("medium", "Missing Content-Security-Policy"),
    "x-content-type-options": ("low", "Missing X-Content-Type-Options"),
    "x-frame-options": ("medium", "Missing anti-framing header"),
    "referrer-policy": ("low", "Missing Referrer-Policy"),
    "permissions-policy": ("low", "Missing Permissions-Policy"),
}


class SecurityHeaders(HttpCheck):
    name = "headers"

    async def check(self, t, ctx):
        r = await self.fetch(ctx, t.url)
        have = {k.lower() for k in r.headers}
        csp = r.headers.get("content-security-policy", "").lower()
        out = []
        for h, (sev, title) in REQ.items():
            if h in have:
                continue
            if h == "x-frame-options" and "frame-ancestors" in csp:
                continue
            out.append(self.finding(
                ctx, t, title=title, severity=sev, url=str(r.url),
                description=f"Security configuration observation: {r.url} omits `{h}`.",
                evidence=f"HTTP {r.status_code}; response header `{h}` is absent",
                remediation=f"Configure the `{h}` HTTP response header.",
                confidence=0.9,
            ))
        return out


class MissingHsts(HttpCheck):
    name = "hsts"

    async def check(self, t, ctx):
        if not t.url.startswith("https"):
            return []
        r = await self.fetch(ctx, t.url)
        if "strict-transport-security" in {k.lower() for k in r.headers}:
            return []
        return [self.finding(ctx, t, title="Missing HSTS", severity="medium", url=str(r.url),
                             description="Security configuration observation: HTTPS response omits Strict-Transport-Security.",
                             evidence=f"HTTP {r.status_code}; Strict-Transport-Security header absent",
                             remediation="Add Strict-Transport-Security: max-age=31536000; includeSubDomains.",
                             confidence=0.9)]
