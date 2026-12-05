from __future__ import annotations

import asyncio
import re

from ..dependencies import inspect_tool
from ..processes import spawn, terminate

DOMAIN = re.compile(r"([a-z0-9]{15,}\.(?:oast\.(?:pro|online|fun|site|me)|interact\.sh))")


class InteractshSession:
    def __init__(self, cfg, dependency=None):
        self.cfg = cfg
        self.dependency = dependency
        self.proc = None
        self.domain = None
        self._reader = None
        self.error = None
        self.unavailable = False

    async def start(self) -> bool:
        dependency = self.dependency or inspect_tool("interactsh", self.cfg)
        if not dependency.available:
            self.unavailable = True
            self.error = dependency.message
            return False
        argv = [
            *dependency.command, "-json", "-server", self.cfg.interactsh_server,
        ]
        try:
            self.proc = await spawn(
                argv, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT
            )
        except FileNotFoundError:
            self.unavailable = True
            self.error = "interactsh-client disappeared after dependency preflight."
            return False
        self._reader = asyncio.create_task(self._read())
        for _ in range(60):
            if self.domain:
                return True
            if self.proc.returncode is not None:
                self.error = "interactsh-client exited before registering its callback domain."
                return False
            await asyncio.sleep(0.5)
        self.error = "interactsh-client did not register a callback domain before timeout."
        return False

    async def _read(self):
        async for raw in self.proc.stdout:
            m = DOMAIN.search(raw.decode("utf-8", "replace"))
            if m and not self.domain:
                self.domain = m.group(1)

    def payload_url(self) -> str:
        return f"http://{self.domain}" if self.domain else ""

    async def stop(self):
        if self.proc:
            await terminate(self.proc)
        if self._reader:
            await self._reader
