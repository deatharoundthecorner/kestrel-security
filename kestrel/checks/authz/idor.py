from __future__ import annotations

from .base import AuthzCheck, id_positions, looks_like_login, mutate, similarity


class CrossIdentityIdor(AuthzCheck):
    name = "authz-idor"

    async def check(self, t, ctx):
        if not id_positions(t.url):
            return []
        authed = ctx.sessions.authed()
        if len(authed) < 2:
            return []
        base = authed[0]
        bl = await self.as_(ctx, t.url, base)
        if bl.status_code != 200 or looks_like_login(bl.text):
            return []
        out = []
        for other in ctx.sessions.siblings(base) or ctx.sessions.higher_than(base):
            r = await self.as_(ctx, t.url, other)
            if r.status_code != 200 or looks_like_login(r.text):
                continue
            ratio = similarity(bl.text, r.text)
            if ratio < ctx.cfg.authz_threshold:
                continue
            out.append(self.finding(ctx, t, title="Cross-identity access (possible IDOR)",
                                    severity="high", url=t.url,
                                    description=f"`{base.name}` and `{other.name}` both read it.",
                                    evidence=f"{len(bl.content)}b / {len(r.content)}b, {ratio:.0%}",
                                    remediation="Scope lookups by caller identity.",
                                    confidence=0.65, auth_required=True))
        return out


class SequentialObjectAccess(AuthzCheck):
    name = "authz-enum"

    async def check(self, t, ctx):
        pos = id_positions(t.url)
        if not pos or not ctx.sessions.authed():
            return []
        s = ctx.sessions.authed()[0]
        bl = await self.as_(ctx, t.url, s)
        if bl.status_code != 200 or looks_like_login(bl.text):
            return []
        for kind, key in pos[:2]:
            for d in (1, -1):
                n = mutate(t.url, kind, key, d)
                if not n:
                    continue
                r = await self.as_(ctx, n, s)
                if r.status_code != 200 or looks_like_login(r.text):
                    continue
                ratio = similarity(bl.text, r.text)
                if ratio < 0.55 or ratio > 0.995:
                    continue
                return [self.finding(ctx, t, title="Predictable object reference",
                                     severity="medium", url=n,
                                     description="Adjacent identifier resolves.",
                                     evidence=f"{n} -> 200", remediation="Add per-object authz.",
                                     confidence=0.55, auth_required=True)]
        return []
