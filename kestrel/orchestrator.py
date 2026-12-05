from __future__ import annotations

import asyncio
from collections import defaultdict
from dataclasses import dataclass, field

from aiolimiter import AsyncLimiter

from .adapters.base import AdapterExecutionError, AdapterTimeout, AdapterUnavailable
from .dependencies import SCANNER_SPECS, inspect_tool
from .redaction import redact_text

_SCANNER_NAMES = {spec.name for spec in SCANNER_SPECS}


@dataclass
class AdapterOutcome:
    name: str
    status: str
    results: list = field(default_factory=list)
    version: str | None = None
    path: str | None = None
    error: str | None = None


class Orchestrator:
    def __init__(self, cfg):
        self.cfg = cfg
        self.jobs = asyncio.Semaphore(cfg.max_parallel_jobs)
        self.solo = asyncio.Semaphore(1)
        self.global_limit = AsyncLimiter(cfg.global_rps, 1)
        self.host_limits = defaultdict(lambda: AsyncLimiter(cfg.per_host_rps, 1))

    async def run(self, adapter, target, ctx):
        name = getattr(adapter, "name", adapter.__class__.__name__)
        dependency = None
        if not getattr(adapter, "internal", False):
            dependency = ctx.scanner_dependencies.get(name)
        if target.recon_only:
            if adapter.name != "subfinder" or not ctx.scope.is_recon_seed(target.host):
                return AdapterOutcome(name, "skipped", error="Target is recon-only.")
        else:
            ctx.scope.check(target.host)
            if not ctx.cfg.dry_run:
                await ctx.scope.resolve_addresses(
                    target.host, target.port or (443 if target.scheme == "https" else 80)
                )
        if (
            not ctx.cfg.dry_run
            and not getattr(adapter, "internal", False)
            and name in _SCANNER_NAMES
            and dependency is None
        ):
            dependency = inspect_tool(name, ctx.cfg)
            ctx.scanner_dependencies[name] = dependency
        if dependency is not None and not dependency.available:
            outcome = AdapterOutcome(
                name, "unavailable_dependency", version=dependency.version,
                path=dependency.path, error=dependency.message,
            )
            await ctx.emit("scanner_result", self._event_data(adapter, outcome))
            return outcome
        if (
            not ctx.cfg.dry_run
            and not getattr(adapter, "internal", False)
            and not ctx.cfg.allow_external_scanners
        ):
            outcome = AdapterOutcome(
                name, "skipped",
                version=dependency.version if dependency else None,
                path=dependency.path if dependency else None,
                error=(
                    "External scanner execution is disabled by default because external binaries "
                    "resolve DNS and redirects internally. Set KESTREL_ALLOW_EXTERNAL_SCANNERS=true "
                    "in controlled environments to enable."
                ),
            )
            await ctx.emit("scanner_result", self._event_data(adapter, outcome))
            return outcome
        gate = self.solo if adapter.intrusive else self.jobs
        await ctx.emit("scanner_started", {
            "scanner": name, "stage": self._stage_name(adapter),
        })
        async with gate:
            async with self.global_limit:
                async with self.host_limits[target.host]:
                    try:
                        results = await adapter.run(target, ctx)
                        outcome = AdapterOutcome(
                            name, "skipped" if ctx.cfg.dry_run else "completed",
                            results=results or [],
                            version=dependency.version if dependency else None,
                            path=dependency.path if dependency else None,
                            error="Dry-run mode; scanner was not executed." if ctx.cfg.dry_run else None,
                        )
                    except (FileNotFoundError, AdapterUnavailable) as exc:
                        message = redact_text(str(exc))[:500]
                        ctx.log.warning(f"[yellow]{name} unavailable: {message}[/]")
                        outcome = AdapterOutcome(
                            name, "unavailable_dependency",
                            version=dependency.version if dependency else None,
                            path=dependency.path if dependency else None,
                            error=message,
                        )
                    except AdapterExecutionError as exc:
                        outcome = AdapterOutcome(
                            name, "failed", results=exc.results,
                            version=dependency.version if dependency else None,
                            path=dependency.path if dependency else None,
                            error=redact_text(str(exc))[:500],
                        )
                    except AdapterTimeout as exc:
                        message = redact_text(str(exc))[:500]
                        ctx.log.warning(f"[yellow]{message}[/]")
                        outcome = AdapterOutcome(
                            name, "failed", version=dependency.version if dependency else None,
                            path=dependency.path if dependency else None, error=message,
                        )
                    except asyncio.CancelledError:
                        raise
                    except Exception as exc:
                        raw_msg = str(exc).strip() or type(exc).__name__
                        message = redact_text(raw_msg)[:500]
                        ctx.log.warning(f"[yellow]{name}: {message}[/]")
                        outcome = AdapterOutcome(
                            name, "failed", version=dependency.version if dependency else None,
                            path=dependency.path if dependency else None, error=message,
                        )
        await ctx.emit("scanner_result", self._event_data(adapter, outcome))
        return outcome

    @staticmethod
    def _event_data(adapter, outcome: AdapterOutcome) -> dict:
        return {
            "scanner": outcome.name,
            "stage": Orchestrator._stage_name(adapter),
            "status": outcome.status,
            "version": outcome.version,
            "path": outcome.path,
            "error": outcome.error,
            "result_count": len(outcome.results),
        }

    @staticmethod
    def _stage_name(adapter) -> str | None:
        stage = getattr(adapter, "stage", None)
        return stage.name.lower() if stage is not None else None
