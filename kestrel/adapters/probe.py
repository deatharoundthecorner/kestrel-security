from __future__ import annotations

import json
from urllib.parse import urlsplit

from ..models import Stage, Target
from ..scope import OutOfScope
from .base import Adapter


class Httpx(Adapter):
    name, stage, timeout = "httpx", Stage.PROBE, 900

    def build(self, t, ctx):
        return ["httpx", "-u", t.url, "-json", "-silent", "-td", "-timeout", "10"]

    def parse(self, out, t, ctx):
        live = []
        for line in out.splitlines():
            try:
                d = json.loads(line)
            except json.JSONDecodeError:
                continue
            try:
                host = ctx.scope.check(d.get("host", ""))
                scheme = str(d.get("scheme", "https")).lower()
                if scheme not in {"http", "https"}:
                    continue
                port = int(d["port"]) if d.get("port") is not None else None
                if port is not None and not 1 <= port <= 65535:
                    continue
            except OutOfScope:
                continue
            except (TypeError, ValueError):
                continue
            live.append(Target(host=host, port=port, scheme=scheme, path=d.get("path", "/")))
        return live


class Katana(Adapter):
    name, stage, timeout = "katana", Stage.DISCOVER, 1200

    def build(self, t, ctx):
        argv = ["katana", "-u", t.url, "-jsonl", "-silent", "-d", "2", "-jc"]
        if ctx.sessions.authed():
            for k, v in ctx.sessions.authed()[0].headers.items():
                argv += ["-H", f"{k}: {v}"]
        return argv

    def parse(self, out, t, ctx):
        seen, found = set(), []
        for line in out.splitlines():
            try:
                url = json.loads(line).get("request", {}).get("endpoint", "")
            except json.JSONDecodeError:
                continue
            if not url or url in seen:
                continue
            seen.add(url)
            try:
                host = ctx.scope.check(url)
                p = urlsplit(url)
                if p.scheme.lower() not in {"http", "https"}:
                    continue
                found.append(Target(host=host, port=p.port,
                                    scheme=p.scheme.lower(), path=p.path or "/"))
            except (OutOfScope, ValueError):
                continue
        return found[:500]
