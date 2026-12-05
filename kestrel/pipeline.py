from __future__ import annotations

import asyncio
import copy

import httpx

from .adapters import interactsh
from .adapters.registry import for_stage
from .agent import TriageAgent
from .auth import resolve
from .checks import ALL as CHECKS
from .checks import AUTHZ
from .checks.probe import HttpProbe
from .context import Context
from .dependencies import inspect_tools, required_scanner_names
from .enrich import Enricher
from .models import STAGE_NAMES, Finding, Stage, Target
from .networking import create_scoped_client, create_ssl_context
from .orchestrator import AdapterOutcome, Orchestrator
from .redaction import redact_text
from .score import exploitability


def _aggregate_status(statuses: list[str]) -> str:
    if not statuses or all(status == "skipped" for status in statuses):
        return "skipped"
    if all(status == "completed" for status in statuses):
        return "completed"
    if any(status in {"completed", "partially_completed"} for status in statuses):
        return "partially_completed"
    if any(status == "failed" for status in statuses):
        return "failed"
    if any(status == "unavailable_dependency" for status in statuses):
        return "unavailable_dependency"
    return "skipped"


def _scan_status(stage_results: dict[str, dict], assessment_mode: str = "full") -> str:
    statuses = [result["status"] for result in stage_results.values()]
    if assessment_mode in {"basic", "authenticated"}:
        relevant = [
            result["status"] for name, result in stage_results.items()
            if name in {"probe", "detect"} or result["status"] in {"completed", "failed", "partially_completed"}
        ]
        if relevant:
            return _aggregate_status(relevant)
    return _aggregate_status(statuses)


async def run_scan(
    scan_id, scope, cfg, store, stages, log, progress=None,
    initial_target: Target | None = None, assessment_mode: str = "full",
):
    ctx = Context(scan_id=scan_id, cfg=cfg, scope=scope, store=store, log=log)
    ctx.progress = progress
    sess = None
    targets = []
    failure = None
    status = "running"
    allf = []
    completed_stages = []
    stage_results = {}
    scanner_results = {}
    scanner_statuses = {}

    try:
        cfg.ensure_dirs()
        orch = Orchestrator(cfg)
        enr = Enricher(cfg.artifacts / "cache")
        agent = TriageAgent(cfg)
        if initial_target:
            targets.append(initial_target.model_copy(
                update={"host": scope.check(initial_target.host)}
            ))
        else:
            for host in scope.roots():
                targets.append(Target(host=scope.check(host)))
            if not targets:
                targets = [Target(host=host, recon_only=True) for host in scope.recon_roots()]
                if any(not scope.is_recon_seed(target.host) for target in targets):
                    raise ValueError("wildcard recon roots did not pass scope validation")
        if not targets:
            raise ValueError("scope contains no allowed assessment or recon roots")
        scanner_names = required_scanner_names(stages, cfg.intrusive, cfg)
        dependencies = {}
        if not cfg.dry_run:
            dependencies = await asyncio.to_thread(inspect_tools, scanner_names, cfg)
        ctx.scanner_dependencies = dependencies
        for name in scanner_names:
            dependency = dependencies.get(name)
            if dependency is None:
                scanner_results[name] = {
                    "name": name, "status": "skipped", "dependency_status": "not_checked",
                    "attempts": 0, "successful": 0, "failed": 0, "unavailable": 0,
                    "skipped": 0, "result_count": 0,
                    "error": "Dry-run mode; dependency was not checked.",
                }
                scanner_statuses[name] = []
                continue
            scanner_results[name] = {
                "name": name, "stage": dependency.stage,
                "status": "pending" if dependency.available else "unavailable_dependency",
                "dependency_status": dependency.status,
                "version": dependency.version, "path": dependency.path,
                "attempts": 0, "successful": 0, "failed": 0, "unavailable": 0,
                "skipped": 0, "result_count": 0, "error": dependency.message,
            }
            scanner_statuses[name] = []
            if not dependency.available:
                await ctx.emit("scanner_result", {
                    "scanner": name, "stage": dependency.stage,
                    "status": "unavailable_dependency", "version": dependency.version,
                    "path": dependency.path, "error": dependency.message,
                })
        store.update_scan_execution(
            scan_id, stage_results=stage_results, scanner_results=scanner_results,
        )
        store.set_scan_status(scan_id, "running")
        for target in targets:
            store.add_asset(
                scan_id, host=target.host, port=target.port, scheme=target.scheme,
                path=target.path.partition("?")[0],
                source="scope" if not target.recon_only else "wildcard seed",
            )
        await ctx.emit("scan_started", {"scan_id": scan_id})
        if cfg.interactsh_server and not cfg.dry_run:
            dependency = dependencies.get("interactsh")
            if dependency and not dependency.available:
                scanner_results["interactsh"]["status"] = "unavailable_dependency"
            else:
                sess = interactsh.InteractshSession(cfg, dependency)
                try:
                    if await sess.start():
                        ctx.interactsh = sess
                        scanner_results["interactsh"]["status"] = "completed"
                        scanner_results["interactsh"]["attempts"] = 1
                        scanner_results["interactsh"]["successful"] = 1
                    else:
                        status_key = "unavailable" if sess.unavailable else "failed"
                        scanner_results["interactsh"]["status"] = (
                            "unavailable_dependency" if sess.unavailable else "failed"
                        )
                        scanner_results["interactsh"]["attempts"] = 1
                        scanner_results["interactsh"][status_key] = 1
                        scanner_results["interactsh"]["error"] = sess.error
                except Exception as exc:
                    scanner_results["interactsh"]["status"] = "failed"
                    scanner_results["interactsh"]["attempts"] = 1
                    scanner_results["interactsh"]["failed"] = 1
                    scanner_results["interactsh"]["error"] = redact_text(str(exc))[:500]
                await ctx.emit("scanner_result", {
                    "scanner": "interactsh", "stage": None,
                    "status": scanner_results["interactsh"]["status"],
                    "version": dependency.version if dependency else None,
                    "path": dependency.path if dependency else None,
                    "error": scanner_results["interactsh"]["error"],
                })
            store.update_scan_execution(
                scan_id, stage_results=stage_results, scanner_results=scanner_results,
            )

        async with create_scoped_client(scope, cfg) as client:
            ctx.client = client
            if scope.auth and not cfg.dry_run:
                ctx.sessions = await resolve(scope, client, log)

            for name in stages:
                stage = STAGE_NAMES.get(name)
                if not stage or not targets:
                    continue
                store.update_scan_progress(
                    scan_id, stage=name, completed_stages=completed_stages,
                    completed_tasks=0,
                )
                await ctx.emit("stage_started", {"stage": name})
                ads = for_stage(stage, cfg.intrusive)
                if stage is Stage.PROBE:
                    ads = [HttpProbe(), *ads]
                if stage is Stage.DETECT:
                    ads += [c() for c in CHECKS]
                    if ctx.sessions:
                        ads += [c() for c in AUTHZ if not c.intrusive or cfg.intrusive]
                internal_names = {a.name for a in ads if getattr(a, "internal", False)}
                jobs = [
                    (adapter, target)
                    for target in targets for adapter in ads
                    if not target.recon_only
                    or (stage is Stage.RECON and adapter.name == "subfinder")
                ]
                if not jobs:
                    stage_results[name] = {
                        "status": "skipped", "completed_tasks": 0, "total_tasks": 0,
                        "error": "No eligible scanner tasks for this stage.",
                    }
                    for adapter in ads:
                        scanner_results.setdefault(adapter.name, {
                            "name": adapter.name, "stage": name,
                            "status": "skipped", "attempts": 0, "successful": 0,
                            "failed": 0, "unavailable": 0, "skipped": 0,
                            "result_count": 0,
                        })
                        if not scanner_statuses.get(adapter.name):
                            scanner_statuses[adapter.name] = ["skipped"]
                            scanner_results[adapter.name]["status"] = "skipped"
                    store.update_scan_execution(
                        scan_id, stage_results=stage_results,
                        scanner_results=scanner_results,
                    )
                    await ctx.emit("stage_completed", {
                        "stage": name, "status": "skipped",
                        "completed_tasks": 0, "total_tasks": 0,
                    })
                    continue
                store.update_scan_progress(scan_id, total_tasks=len(jobs))
                await ctx.emit("stage_progress", {
                    "stage": name, "completed_tasks": 0, "total_tasks": len(jobs),
                })

                async def run_one(adapter, target):
                    return await orch.run(copy.copy(adapter), target, ctx)

                pending = [asyncio.create_task(run_one(adapter, target))
                           for adapter, target in jobs]
                completed_tasks = 0
                nxt = []
                stage_task_statuses = []
                required_task_statuses = []
                try:
                    for task in asyncio.as_completed(pending):
                        outcome: AdapterOutcome = await task
                        completed_tasks += 1
                        stage_task_statuses.append(outcome.status)
                        if outcome.name in internal_names or outcome.status != "unavailable_dependency":
                            required_task_statuses.append(outcome.status)
                        scanner_statuses.setdefault(outcome.name, []).append(outcome.status)
                        scanner = scanner_results.setdefault(outcome.name, {
                            "name": outcome.name, "stage": name, "attempts": 0,
                            "successful": 0, "failed": 0, "unavailable": 0,
                            "skipped": 0, "result_count": 0,
                        })
                        scanner["attempts"] += 1
                        scanner["version"] = outcome.version or scanner.get("version")
                        scanner["path"] = outcome.path or scanner.get("path")
                        if outcome.status == "completed":
                            scanner["successful"] += 1
                        elif outcome.status == "failed":
                            scanner["failed"] += 1
                        elif outcome.status == "unavailable_dependency":
                            scanner["unavailable"] += 1
                        elif outcome.status == "skipped":
                            scanner["skipped"] += 1
                        scanner["result_count"] += len(outcome.results)
                        scanner["status"] = _aggregate_status(scanner_statuses[outcome.name])
                        scanner["error"] = outcome.error
                        store.update_scan_progress(
                            scan_id, stage=name, completed_stages=completed_stages,
                            completed_tasks=completed_tasks, total_tasks=len(jobs),
                        )
                        await ctx.emit("stage_progress", {
                            "stage": name, "completed_tasks": completed_tasks,
                            "total_tasks": len(jobs),
                        })
                        store.update_scan_execution(
                            scan_id, stage_results=stage_results,
                            scanner_results=scanner_results,
                        )
                        for item in outcome.results:
                            if isinstance(item, Target):
                                if ctx.ok(item):
                                    nxt.append(item)
                                    store.add_asset(
                                        scan_id, host=item.host, port=item.port,
                                        scheme=item.scheme, path=item.path,
                                        source="discovery",
                                    )
                                    await ctx.emit("asset_discovered", {
                                        "host": item.host, "port": item.port,
                                        "scheme": item.scheme, "path": item.path,
                                    })
                            elif isinstance(item, Finding):
                                item.score = exploitability(item)
                                if item.status != "false_positive":
                                    is_new = store.add(item)
                                    if is_new:
                                        await ctx.emit(
                                            "finding_discovered",
                                            {"finding": store.get_by_fingerprint(
                                                scan_id, item.fingerprint()
                                            )},
                                        )
                                allf.append(item)
                finally:
                    for task in pending:
                        if not task.done():
                            task.cancel()
                    if pending:
                        await asyncio.gather(*pending, return_exceptions=True)
                if nxt:
                    targets = nxt[:2000]
                if assessment_mode in {"basic", "authenticated"} and required_task_statuses:
                    stage_status = _aggregate_status(required_task_statuses)
                else:
                    stage_status = _aggregate_status(stage_task_statuses)
                stage_results[name] = {
                    "status": stage_status,
                    "completed_tasks": completed_tasks,
                    "total_tasks": len(jobs),
                    "scanners": sorted({adapter.name for adapter, _ in jobs}),
                }
                if stage_status == "completed":
                    completed_stages.append(name)
                store.update_scan_progress(
                    scan_id, stage=name, completed_stages=completed_stages,
                    completed_tasks=completed_tasks, total_tasks=len(jobs),
                )
                store.update_scan_execution(
                    scan_id, stage_results=stage_results,
                    scanner_results=scanner_results,
                )
                await ctx.emit("stage_completed", {
                    "status": stage_status,
                    "stage": name, "completed_tasks": completed_tasks,
                    "total_tasks": len(jobs),
                })

            if allf:
                kev = set()
                async with httpx.AsyncClient(
                    verify=create_ssl_context(cfg.ca_bundle), timeout=cfg.request_timeout
                ) as intel_client:
                    try:
                        kev = await enr.kev_set(intel_client)
                    except Exception as exc:
                        log.warning(
                            f"[yellow]KEV enrichment unavailable: "
                            f"{redact_text(str(exc))[:300]}[/]"
                        )
                    for f in allf:
                        if f.cve:
                            f.in_kev = f.cve in kev
                            f.epss = await enr.epss(intel_client, f.cve)
                await agent.triage(allf)
                for f in allf:
                    f.score = exploitability(f)
                    store.refresh(f)
    except asyncio.CancelledError as exc:
        status = "cancelled"
        failure = exc
    except BaseException as exc:
        status = "failed"
        failure = exc
    finally:
        if sess:
            try:
                await sess.stop()
            except Exception as exc:
                log.warning(f"[yellow]Interactsh cleanup failed: {redact_text(str(exc))[:300]}[/]")
                if failure is None:
                    failure = exc
                    status = "failed"
        if failure is None and status != "cancelled":
            status = _scan_status(stage_results, assessment_mode=assessment_mode)
        terminal_error = redact_text(str(failure))[:2000] if failure is not None else None
        if failure is None and status in {
            "partially_completed", "failed", "unavailable_dependency",
        }:
            issues = [
                f"{name}: {result['error']}"
                for name, result in scanner_results.items()
                if result.get("status") in {"failed", "unavailable_dependency"}
                and result.get("error")
            ]
            if issues:
                terminal_error = redact_text("; ".join(issues))[:2000]
            elif status == "failed":
                terminal_error = "All required scanner tasks failed."
        store.set_scan_status(scan_id, status, terminal_error)
        store.update_scan_execution(
            scan_id, stage_results=stage_results, scanner_results=scanner_results,
        )
        await ctx.emit("scan_" + status, {
            "status": status, "error": terminal_error,
        })
    if failure is not None:
        raise failure
