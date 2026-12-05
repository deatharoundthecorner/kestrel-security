from __future__ import annotations

import asyncio
import os
import shlex
from urllib.parse import urlsplit

from .networking import create_ssl_context
from .processes import communicate, spawn
from .redaction import redact_text
from .scope import OutOfScope, Scope

PROMPT = "Write a minimal markdown PoC: Prerequisites, Command (bash/curl), Expected, Cleanup.\n\n"


class PocWriter:
    def __init__(self, cfg):
        self.cfg = cfg

    async def generate(self, f):
        if not self.cfg.llm_api_key:
            return self._tpl(f)
        import httpx
        try:
            async with httpx.AsyncClient(verify=create_ssl_context(self.cfg.ca_bundle)) as c:
                r = await c.post(self.cfg.llm_base_url.rstrip("/") + "/chat/completions",
                                 headers={"Authorization": f"Bearer {self.cfg.llm_api_key}"},
                                 json={"model": self.cfg.llm_model, "temperature": 0.2,
                                       "messages": [{"role": "user", "content":
                                                     PROMPT + redact_text(f.title) + "\n"
                                                     + redact_text(f.url or "") + "\n"
                                                     + redact_text(f.evidence[:600])}]},
                                 timeout=120)
                r.raise_for_status()
                return r.json()["choices"][0]["message"]["content"]
        except (httpx.HTTPError, ValueError, KeyError):
            return self._tpl(f)

    def _tpl(self, f):
        if not f.url:
            return (f"## {redact_text(f.title)}\n\n```\n"
                    f"{redact_text(f.evidence[:400])}\n```\n")
        ck = "-H 'Cookie: session=TOKEN' " if f.auth_required else ""
        return (f"## {redact_text(f.title)}\n\n```bash\ncurl -sS -D- {ck}"
                f"'{redact_text(f.url)}'\n```\n\n"
                f"Expected: {redact_text(f.description or f.evidence[:200])}\n")

    async def execute(self, poc, scope: Scope | None = None):
        if scope is None:
            return 1, "an authorized scope is required to execute a PoC"
        cmds = [l.strip() for l in poc.splitlines() if l.strip().startswith("curl ")]
        if not cmds:
            return 1, "no curl command"
        try:
            args = shlex.split(cmds[0], posix=True)
        except ValueError as exc:
            return 1, f"invalid curl command: {exc}"
        if not args or args[0].lower() not in {"curl", "curl.exe"}:
            return 1, "only curl commands are supported"
        headers = []
        url = None
        index = 1
        while index < len(args):
            arg = args[index]
            if arg in {"-sS", "-D-"}:
                index += 1
                continue
            if arg == "-H" and index + 1 < len(args):
                header = args[index + 1]
                if "\r" in header or "\n" in header:
                    return 1, "invalid header"
                headers.extend(["-H", header])
                index += 2
                continue
            if arg.startswith("http://") or arg.startswith("https://"):
                if url is not None:
                    return 1, "only one URL is supported"
                url = arg
                index += 1
                continue
            return 1, f"unsupported curl option: {arg}"
        if not url:
            return 1, "curl command must include a URL"
        try:
            host = scope.check(url)
            parsed = urlsplit(url)
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            address = (await scope.resolve_addresses(host, port))[0]
        except (ValueError, OutOfScope) as exc:
            return 1, redact_text(str(exc))[:300]
        resolve_host = f"[{host}]" if ":" in host else host
        address = f"[{address}]" if ":" in address else address
        argv = [
            "curl.exe" if os.name == "nt" else "curl",
            "--max-time", "60", "--resolve", f"{resolve_host}:{port}:{address}",
            *(["--cacert", str(self.cfg.ca_bundle)] if self.cfg.ca_bundle else []),
            *headers, url,
        ]
        try:
            p = await spawn(argv, stderr=asyncio.subprocess.STDOUT)
            out, _ = await communicate(p, 60)
        except asyncio.TimeoutError:
            return 124, "timeout"
        except asyncio.CancelledError:
            raise
        try:
            return p.returncode or 0, redact_text(out.decode("utf-8", "replace"))[:4000]
        finally:
            if p.returncode is None:
                p.kill()
                await p.wait()
