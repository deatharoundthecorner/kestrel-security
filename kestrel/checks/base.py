from __future__ import annotations

from ..adapters.base import Adapter
from ..models import Stage


class HttpCheck(Adapter):
    stage = Stage.DETECT
    internal = True

    def build(self, t, ctx):
        return []

    async def run(self, t, ctx):
        if ctx.cfg.dry_run:
            ctx.log.print(f"[dim]dry-run: {self.name} {t.url}[/]")
            return []
        if ctx.client is None:
            return []
        return await self.check(t, ctx) or []

    async def check(self, t, ctx):
        raise NotImplementedError

    async def fetch(self, ctx, url, **kw):
        h = {"User-Agent": ctx.cfg.user_agent}
        h.update(kw.pop("headers", {}) or {})
        return await ctx.client.get(url, headers=h, follow_redirects=True, **kw)
