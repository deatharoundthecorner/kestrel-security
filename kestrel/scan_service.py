from __future__ import annotations

import asyncio
import ipaddress
from pathlib import Path
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .config import Settings
from .console import KestrelConsole
from .models import STAGE_NAMES, Scan, Target
from .pipeline import run_scan
from .scope import OutOfScope, Scope, load as load_scope, normalize
from .store import Store


DEFAULT_STAGES = ["recon", "probe", "ports", "discover", "detect"]
INTRUSIVE_CAPABLE_STAGES = {"detect", "exploit"}


def parse_target_url(value: str) -> Target:
    if (not isinstance(value, str) or not value or value != value.strip()
            or any(ord(char) <= 32 or ord(char) == 127 for char in value)):
        raise ValueError("target_url must be an absolute HTTP(S) URL without whitespace")
    try:
        parsed = urlsplit(value)
        scheme = parsed.scheme.lower()
        if scheme not in {"http", "https"}:
            raise ValueError("target_url must use http or https")
        if not parsed.netloc or parsed.username is not None or parsed.password is not None:
            raise ValueError("target_url must include a host and must not contain credentials")
        if "#" in value:
            raise ValueError("target_url fragments are not supported")
        if parsed.netloc.endswith(":"):
            raise ValueError("target_url port must not be empty")
        port = parsed.port
        if port == 0:
            raise ValueError("target_url port must be between 1 and 65535")
        hostname = parsed.hostname or ""
    except ValueError as exc:
        raise ValueError(f"invalid target_url: {exc}") from exc

    host = normalize(hostname)
    if not host:
        raise ValueError("target_url contains an invalid host")
    path = parsed.path or "/"
    if parsed.query:
        path += f"?{parsed.query}"
    return Target(host=host, port=port, scheme=scheme, path=path)


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scope_file: str | None = Field(default=None, min_length=1, max_length=2048)
    target_url: str | None = Field(default=None, max_length=2048)
    authorization_confirmed: bool = False
    allow_cidrs: list[str] = Field(default_factory=list, max_length=64)
    assessment_name: str | None = Field(default=None, max_length=120)
    assessment_mode: str = Field(default="full", pattern=r"^(basic|authenticated|lab|full)$")
    auth_profile_id: str | None = Field(default=None, min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_-]+$")
    stages: list[str] = Field(default_factory=lambda: DEFAULT_STAGES.copy(), min_length=1)
    intrusive: bool = False
    confirm_intrusive: bool = False

    @field_validator("target_url")
    @classmethod
    def valid_target_url(cls, value):
        if value is not None:
            parse_target_url(value)
        return value

    @field_validator("allow_cidrs")
    @classmethod
    def valid_allow_cidrs(cls, value):
        try:
            return [str(ipaddress.ip_network(item, strict=False)) for item in value]
        except ValueError as exc:
            raise ValueError(f"invalid allow_cidrs entry: {exc}") from exc

    @field_validator("stages")
    @classmethod
    def valid_stages(cls, value):
        unknown = set(value) - STAGE_NAMES.keys()
        if unknown:
            raise ValueError(f"unknown stage(s): {', '.join(sorted(unknown))}")
        if len(set(value)) != len(value):
            raise ValueError("stages must not contain duplicates")
        return value

    @model_validator(mode="after")
    def intrusive_requires_confirmation(self):
        if bool(self.scope_file) == bool(self.target_url):
            raise ValueError("provide exactly one of scope_file or target_url")
        if self.target_url and not self.authorization_confirmed:
            raise ValueError("URL assessments require authorization_confirmed=true")
        if self.scope_file and self.allow_cidrs:
            raise ValueError("allow_cidrs is only accepted with target_url")
        if self.scope_file and self.auth_profile_id:
            raise ValueError("auth_profile_id is only accepted with target_url")
        if self.assessment_mode == "authenticated" and not self.auth_profile_id and not self.scope_file:
            raise ValueError("authenticated mode requires selecting an authentication profile")
        if self.intrusive and not self.confirm_intrusive:
            raise ValueError("intrusive scans require confirm_intrusive=true")
        if "exploit" in self.stages and not self.intrusive:
            raise ValueError("the exploit stage requires intrusive=true and explicit confirmation")
        return self


class ScanManager:
    def __init__(self, store: Store, cfg: Settings, max_pending: int = 10):
        self.store = store
        self.cfg = cfg
        self.max_pending = max_pending
        self._semaphore = asyncio.Semaphore(max(1, cfg.max_concurrent_scans))
        self._tasks: dict[str, asyncio.Task] = {}
        self._lock = asyncio.Lock()

    async def recover_stale(self) -> None:
        for scan in self.store.scans():
            if scan["status"] in {"pending", "running"}:
                self.store.set_scan_status(
                    scan["id"], "failed",
                    "Kestrel restarted before the assessment completed.",
                )
                self.store.add_event(scan["id"], "scan_failed", {
                    "status": "failed", "error": "Kestrel restarted before completion.",
                })

    async def start(self, request: ScanRequest) -> dict:
        initial_target = None
        scope_path = None
        if request.target_url:
            initial_target = parse_target_url(request.target_url)
            allow_hosts = [initial_target.host]
            cidrs = [ipaddress.ip_network(item, strict=False) for item in request.allow_cidrs]
            auth_spec: dict = {}
            program_name = request.assessment_name or initial_target.host
            if request.auth_profile_id:
                profile = self.store.get_auth_profile(request.auth_profile_id)
                if not profile:
                    raise FileNotFoundError(
                        f"authentication profile not found: {request.auth_profile_id}"
                    )
                allow_hosts = list(profile.get("allow") or [initial_target.host])
                if not cidrs:
                    cidrs = [
                        ipaddress.ip_network(item, strict=False)
                        for item in (profile.get("allow_cidrs") or [])
                    ]
                auth_sessions = []
                for role in profile.get("sessions") or []:
                    if not isinstance(role, dict):
                        continue
                    header_name = str(role.get("header_name") or "").strip()
                    cred_ref = str(role.get("credential_ref") or "").strip()
                    headers = {header_name: cred_ref} if header_name and cred_ref else {}
                    auth_sessions.append({
                        "name": str(role.get("name") or "role"),
                        "level": int(role.get("level") or 0),
                        **({"headers": headers} if headers else {}),
                    })
                auth_spec = {"sessions": auth_sessions}
            scope = Scope(
                program=program_name,
                allow=allow_hosts,
                cidrs=cidrs,
                auth=auth_spec,
            )
            try:
                scope.check(initial_target.host)
                await scope.resolve_addresses(
                    initial_target.host,
                    initial_target.port or (443 if initial_target.scheme == "https" else 80),
                )
            except OutOfScope as exc:
                raise ValueError(str(exc)) from exc
        else:
            if request.scope_file is None:
                raise ValueError("scope_file is required when target_url is not provided")
            scope_path = Path(request.scope_file).expanduser().resolve()
            if not scope_path.is_file():
                raise FileNotFoundError(f"scope file not found: {scope_path}")
            scope = load_scope(scope_path)
        if not scope.roots() and not scope.recon_roots():
            raise ValueError("scope must contain at least one valid allow root")
        intrusive_requested = request.intrusive and any(
            stage in INTRUSIVE_CAPABLE_STAGES for stage in request.stages
        )
        if intrusive_requested and not self.cfg.intrusive:
            raise ValueError("intrusive stages require KESTREL_INTRUSIVE=true")
        intrusive_enabled = intrusive_requested and self.cfg.intrusive

        async with self._lock:
            self._tasks = {sid: task for sid, task in self._tasks.items() if not task.done()}
            if len(self._tasks) >= self.max_pending:
                raise RuntimeError("assessment queue is full")
            scan = Scan(
                program=request.assessment_name or scope.program,
                scope_file=str(scope_path) if scope_path else "<URL assessment>",
                stages=request.stages,
                intrusive=intrusive_enabled,
            )
            self.store.create_scan(scan)
            self.store.update_scan_scope(scan.id, {
                "program": scope.program,
                "assessment_mode": request.assessment_mode,
                "target_url": (
                    f"{initial_target.scheme}://{initial_target.host}"
                    f"{':' + str(initial_target.port) if initial_target.port else ''}"
                    f"{initial_target.path.partition('?')[0]}"
                    if initial_target else None
                ),
                "allow": scope.allow,
                "deny": scope.deny,
                "allow_cidrs": [str(network) for network in scope.cidrs],
                "identities": [
                    {"name": str(item.get("name") or "session"),
                     "level": int(item.get("level") or 0),
                     "has_credentials": bool(item.get("headers"))}
                    for item in (scope.auth.get("sessions") or [])
                    if isinstance(item, dict)
                ],
                "login_flows": len(scope.auth.get("login") or []),
            })
            if initial_target:
                self.store.add_asset(
                    scan.id, host=initial_target.host, port=initial_target.port,
                    scheme=initial_target.scheme,
                    path=initial_target.path.partition("?")[0], source="scope",
                )
            self.store.add_event(scan.id, "scan_queued", {
                "status": "pending", "stages": scan.stages,
            })
            task = asyncio.create_task(
                self._run(scan, scope, initial_target, request.assessment_mode),
                name=f"kestrel-scan-{scan.id}",
            )
            self._tasks[scan.id] = task
        return self.store.get_scan(scan.id)

    async def _run(
        self, scan: Scan, scope, initial_target: Target | None = None,
        assessment_mode: str = "full",
    ) -> None:
        try:
            async with self._semaphore:
                scan_cfg = self.cfg.model_copy(update={"intrusive": scan.intrusive})
                extra = {"initial_target": initial_target} if initial_target else {}
                if assessment_mode != "full":
                    extra["assessment_mode"] = assessment_mode
                await run_scan(
                    scan.id, scope, scan_cfg, self.store, scan.stages,
                    KestrelConsole(self.store, scan.id, quiet=True),
                    progress=lambda kind, data: self._event(scan.id, kind, data),
                    **extra,
                )
        except asyncio.CancelledError:
            current = self.store.get_scan(scan.id)
            if current and current["status"] in {"pending", "running"}:
                self.store.set_scan_status(scan.id, "cancelled", "Cancelled by user.")
                await self._event(scan.id, "scan_cancelled", {
                    "status": "cancelled", "error": "Cancelled by user.",
                })
        except Exception as exc:
            current = self.store.get_scan(scan.id)
            if current and current["status"] in {"pending", "running"}:
                self.store.set_scan_status(scan.id, "failed", str(exc))
                await self._event(scan.id, "scan_failed", {
                    "status": "failed", "error": str(exc),
                })
        finally:
            async with self._lock:
                self._tasks.pop(scan.id, None)

    async def _event(self, sid: str, event_type: str, data: dict) -> None:
        self.store.add_event(sid, event_type, data)

    async def cancel(self, sid: str) -> dict:
        async with self._lock:
            scan = self.store.get_scan(sid)
            if not scan:
                raise KeyError(sid)
            if scan["status"] not in {"pending", "running"}:
                raise ValueError(f"scan is already {scan['status']}")
            task = self._tasks.get(sid)
            if task is None:
                raise RuntimeError("scan task is not available")
            task.cancel()
            return self.store.get_scan(sid)

    async def shutdown(self) -> None:
        tasks = list(self._tasks.values())
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
