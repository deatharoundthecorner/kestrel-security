from __future__ import annotations

from .base import AuthzCheck, looks_like_login, similarity


class UnauthenticatedAccess(AuthzCheck):
    name = "authz-unauth"

    async def check(self, t, ctx):
        authed = ctx.sessions.authed()
        anon_sessions = [s for s in ctx.sessions.sessions if s.anonymous]
        if not authed or not anon_sessions:
            return []
        a = await self.as_(ctx, t.url, authed[0])
        if a.status_code != 200 or looks_like_login(a.text):
            return []
        anon = await self.as_(ctx, t.url, anon_sessions[0])
        if anon.status_code != 200 or looks_like_login(anon.text):
            return []
        r = similarity(a.text, anon.text)
        if r < 0.55:
            return []
        return [self.finding(ctx, t, title="Content served without authentication",
                             severity="medium", url=t.url,
                             description="Logged-in page returns comparable anon content.",
                             evidence=f"anon {anon.status_code}, {r:.0%} similar",
                             remediation="Enforce session check server-side.",
                             confidence=0.6, auth_required=False)]
