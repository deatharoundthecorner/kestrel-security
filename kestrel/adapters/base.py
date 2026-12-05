from __future__ import annotations

import asyncio
from abc import ABC, abstractmethod

from ..models import Finding, Stage
from ..dependencies import inspect_tool
from ..processes import communicate, spawn
from ..redaction import redact_argv, redact_text


class AdapterTimeout(TimeoutError):
    pass


class AdapterUnavailable(RuntimeError):
    pass


class AdapterExecutionError(RuntimeError):
    def __init__(self, message: str, results: list | None = None):
        super().__init__(message)
        self.results = results or []


class Adapter(ABC):
    name: str = ""
    stage: Stage = Stage.DETECT
    intrusive: bool = False
    timeout: int | None = None
    internal: bool = False

    @abstractmethod
    def build(self, target, ctx) -> list[str]: ...

    def parse(self, stdout, target, ctx) -> list:
        return []

    def cleanup(self) -> None:
        pass

    async def run(self, target, ctx) -> list:
        argv = list(self.build(target, ctx))
        try:
            if ctx.cfg.dry_run:
                ctx.log.print(f"[dim]{' '.join(redact_argv(argv))}[/]")
                return []
            dependency = ctx.scanner_dependencies.get(self.name)
            if dependency is None:
                dependency = inspect_tool(self.name, ctx.cfg)
                ctx.scanner_dependencies[self.name] = dependency
            if not dependency.available:
                raise AdapterUnavailable(dependency.message or f"{self.name} is unavailable.")
            argv[0:1] = dependency.command
            proc = await spawn(argv)
            try:
                out, err = await communicate(proc, self.timeout or ctx.cfg.job_timeout)
            except asyncio.TimeoutError:
                raise AdapterTimeout(f"{self.name} exceeded its execution timeout") from None
            stdout = out.decode("utf-8", "replace")
            stderr = err.decode("utf-8", "replace")
            results = self.parse(stdout, target, ctx)
            if proc.returncode:
                detail = redact_text(stderr.strip())[:500]
                message = (
                    f"{self.name} exited with status {proc.returncode}"
                    f"{': ' + detail if detail else ''}"
                )
                ctx.log.warning(
                    f"[yellow]{message}[/]"
                )
                raise AdapterExecutionError(message, results)
            return results
        finally:
            self.cleanup()

    def finding(self, ctx, target, **kw) -> Finding:
        kw.setdefault("host", target.host)
        kw.setdefault("port", target.port)
        kw.setdefault("source", self.name)
        return Finding(scan_id=ctx.scan_id, **kw)
