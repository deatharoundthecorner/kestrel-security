from __future__ import annotations

import re

from .base import HttpCheck

PAT = [(re.compile(r"(?i)traceback \(most recent call last\)"), "Stack trace disclosed", "medium"),
       (re.compile(r"(?i)phpinfo\(\)"), "phpinfo() exposed", "medium"),
       (re.compile(r"(?i)<title>Index of /"), "Directory listing enabled", "low")]


class InfoDisclosure(HttpCheck):
    name = "disclosure"

    async def check(self, t, ctx):
        r = await self.fetch(ctx, t.url)
        body = r.text[:8000]
        out = []
        for pat, title, sev in PAT:
            m = pat.search(body)
            if m:
                out.append(self.finding(ctx, t, title=title, severity=sev, url=str(r.url),
                                        description=f"On {t.url}.", evidence=m.group(0)[:200],
                                        remediation="Suppress debug output.", confidence=0.5))
        return out
