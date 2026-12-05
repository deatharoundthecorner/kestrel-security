from __future__ import annotations

from urllib.parse import urlsplit

from .base import ADMIN, AuthzCheck, looks_like_login


class VerticalEscalation(AuthzCheck):
    name = "authz-privesc"

    async def check(self, t, ctx):
        low = [s for s in ctx.sessions.authed() if s.level <= 1]
        if not low:
            return []
        s = low[0]
        p = urlsplit(t.url)
        root = f"{p.scheme}://{p.netloc}"
        out = []
        for path in ADMIN:
            r = await self.as_(ctx, root + path, s)
            if r.status_code not in (200, 204) or looks_like_login(r.text):
                continue
            if len(r.content) < 200:
                continue
            out.append(self.finding(ctx, t, title=f"Admin surface as low-priv: {path}",
                                    severity="high", url=root + path,
                                    description=f"`{s.name}` receives admin content.",
                                    evidence=f"HTTP {r.status_code}, {len(r.content)}b",
                                    remediation="Gate admin routes on role.",
                                    confidence=0.6, auth_required=True))
            if len(out) >= 3:
                break
        return out
