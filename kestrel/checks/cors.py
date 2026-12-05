from __future__ import annotations

from .base import HttpCheck

PROBE = "https://kestrel-probe.example"


class CorsReflect(HttpCheck):
    name = "cors"

    async def check(self, t, ctx):
        r = await self.fetch(ctx, t.url, headers={"Origin": PROBE})
        a = r.headers.get("access-control-allow-origin", "")
        c = r.headers.get("access-control-allow-credentials", "").lower() == "true"
        if a not in (PROBE, "*") or (a == "*" and not c):
            return []
        return [self.finding(ctx, t, title="Permissive CORS policy",
                             severity="high" if c else "medium", url=str(r.url),
                             description="Arbitrary origin reflected.",
                             evidence=f"ACAO: {a}", remediation="Allowlist origins.",
                             confidence=0.85)]


class CorsNullOrigin(HttpCheck):
    name = "cors-null"

    async def check(self, t, ctx):
        r = await self.fetch(ctx, t.url, headers={"Origin": "null"})
        if r.headers.get("access-control-allow-origin", "") != "null":
            return []
        return [self.finding(ctx, t, title="CORS trusts `null` origin", severity="low",
                             url=str(r.url), description="null accepted.",
                             evidence="ACAO: null", remediation="Restrict null.",
                             confidence=0.7)]
