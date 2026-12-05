from __future__ import annotations

from urllib.parse import urlsplit

from .base import AuthzCheck, looks_like_login

PATHS = ["/api/me", "/api/user", "/api/profile", "/me", "/profile"]
PAY = {"role": "admin", "is_admin": True, "isAdmin": True, "roles": ["admin"]}


class MassAssignment(AuthzCheck):
    name = "authz-massassign"
    intrusive = True

    async def check(self, t, ctx):
        if not ctx.sessions.authed():
            return []
        s = ctx.sessions.authed()[0]
        p = urlsplit(t.url)
        root = f"{p.scheme}://{p.netloc}"
        for path in PATHS:
            url = root + path
            before = await self.as_(ctx, url, s)
            if before.status_code != 200 or looks_like_login(before.text):
                continue
            r = await self.as_(ctx, url, s, method="PATCH", json=PAY)
            if r.status_code not in (200, 204):
                r = await self.as_(ctx, url, s, method="PUT", json=PAY)
            if r.status_code not in (200, 204) or "admin" not in r.text.lower():
                continue
            return [self.finding(ctx, t, title="Possible mass assignment",
                                 severity="medium", url=url,
                                 description="role/is_admin accepted on write.",
                                 evidence=f"HTTP {r.status_code} — {r.text[:200]}",
                                 remediation="Whitelist assignable fields.",
                                 confidence=0.5, auth_required=True, state_changing=True)]
        return []
