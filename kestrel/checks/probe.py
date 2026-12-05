from __future__ import annotations

import re
import time
from urllib.parse import urlsplit

from ..models import Stage, Target
from .base import HttpCheck

_TITLE_RE = re.compile(r"(?is)<title[^>]*>(.*?)</title>")


class HttpProbe(HttpCheck):
    """Built-in non-intrusive HTTP connectivity and metadata probe."""

    name = "http-probe"
    stage = Stage.PROBE

    async def check(self, t, ctx):
        started = time.perf_counter()
        response = await self.fetch(ctx, t.url)
        elapsed_ms = round((time.perf_counter() - started) * 1000.0, 1)
        final_url = str(response.url)
        parsed = urlsplit(final_url)
        content_type = response.headers.get("content-type", "")
        title = ""
        if "html" in content_type.lower():
            match = _TITLE_RE.search(response.text[:8192])
            if match:
                title = " ".join(match.group(1).split())[:120]
        await ctx.emit("http_probe", {
            "url": t.url,
            "final_url": final_url,
            "redirected": final_url != t.url,
            "status_code": response.status_code,
            "protocol": (parsed.scheme or t.scheme).upper(),
            "response_time_ms": elapsed_ms,
            "server": response.headers.get("server", ""),
            "content_type": content_type.split(";", 1)[0].strip(),
            "title": title,
        })
        if final_url != t.url and parsed.scheme in {"http", "https"} and parsed.hostname:
            path = parsed.path or "/"
            if parsed.query:
                path += f"?{parsed.query}"
            return [Target(
                host=ctx.scope.check(parsed.hostname),
                port=parsed.port,
                scheme=parsed.scheme.lower(),
                path=path,
            )]
        return []
