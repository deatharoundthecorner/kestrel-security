from __future__ import annotations

from .base import HttpCheck


class DangerousMethods(HttpCheck):
    name = "methods"

    async def check(self, t, ctx):
        r = await ctx.client.request("OPTIONS", t.url,
                                     headers={"User-Agent": ctx.cfg.user_agent})
        allow = r.headers.get("allow", "").upper()
        risky = [m for m in ("PUT", "DELETE", "TRACE", "PATCH") if m in allow]
        if not risky:
            return []
        return [self.finding(ctx, t, title=f"Dangerous methods: {', '.join(risky)}",
                             severity="low", url=t.url, description="Risky verbs advertised.",
                             evidence=f"Allow: {allow}", remediation="Disable unused verbs.",
                             confidence=0.6)]
