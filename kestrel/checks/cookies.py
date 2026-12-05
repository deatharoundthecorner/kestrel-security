from __future__ import annotations

from .base import HttpCheck


class CookieFlags(HttpCheck):
    name = "cookies"

    async def check(self, t, ctx):
        r = await self.fetch(ctx, t.url)
        out = []
        for c in r.headers.get_list("set-cookie") if hasattr(r.headers, "get_list") else []:
            low = c.lower()
            name = c.split("=", 1)[0].strip()
            miss = []
            if t.url.startswith("https") and "secure" not in low:
                miss.append("Secure")
            if "httponly" not in low:
                miss.append("HttpOnly")
            if "samesite" not in low:
                miss.append("SameSite")
            if miss:
                out.append(self.finding(ctx, t, title=f"Cookie `{name}` missing {', '.join(miss)}",
                                        severity="medium" if "HttpOnly" in miss else "low",
                                        url=str(r.url), description="Weak cookie flags.",
                                        evidence=c[:300], remediation="Secure; HttpOnly; SameSite",
                                        confidence=0.8))
        return out
