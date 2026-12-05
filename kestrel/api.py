from __future__ import annotations

import asyncio
import hmac
import importlib.metadata
import ipaddress
import json
import platform
import sqlite3
import sys
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path

import yaml
from fastapi import FastAPI, HTTPException, Path as ApiPath, Query, Request
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .config import settings
from .credentials import credential_reference, delete_credential, store_credential
from .dependencies import inspect_tools, scanner_specs
from .redaction import redact
from .report import csv_report, json_report, pdf_report, render, sarif, write
from .results import build_logs, build_results_payload
from .scan_service import ScanManager, ScanRequest
from .scope import normalize as normalize_host
from .store import FINDING_STATUSES, TERMINAL_SCAN_STATUSES, Store

ROOT = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[1]))
UI = ROOT / "ui"
store = Store(settings.db_path)
manager = ScanManager(store, settings)


@asynccontextmanager
async def lifespan(_: FastAPI):
    await manager.recover_stale()
    yield
    await manager.shutdown()


app = FastAPI(title="Kestrel", version="0.3.0", lifespan=lifespan)


class FindingStatusRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: str


class AuthRoleInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_-]+$")
    level: int = Field(default=1, ge=0, le=10)
    header_name: str = Field(default="", max_length=64)
    secret: str | None = Field(default=None, max_length=4096)
    credential_ref: str | None = Field(default=None, max_length=256)

    @field_validator("header_name")
    @classmethod
    def valid_header_name(cls, value: str) -> str:
        cleaned = value.strip()
        if cleaned and any(ch in cleaned for ch in ("\r", "\n", ":")):
            raise ValueError("header_name must not contain newlines or colons")
        return cleaned

    @model_validator(mode="after")
    def validate_role_credentials(self):
        if self.level > 0:
            if not self.header_name:
                raise ValueError(f"role '{self.name}' (level {self.level}) requires a header_name")
            if not (self.secret or self.credential_ref):
                raise ValueError(f"role '{self.name}' requires a secret or keyring:// reference")
        if self.credential_ref and not self.credential_ref.startswith("keyring://"):
            raise ValueError("credential_ref must use the keyring:// scheme")
        return self


class AuthProfileRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=80)
    allow: list[str] = Field(min_length=1, max_length=64)
    allow_cidrs: list[str] = Field(default_factory=list, max_length=64)
    sessions: list[AuthRoleInput] = Field(min_length=1, max_length=16)

    @field_validator("allow")
    @classmethod
    def valid_allow(cls, value: list[str]) -> list[str]:
        cleaned = []
        for item in value:
            pattern = item.strip()
            candidate = pattern[2:] if pattern.startswith("*.") else pattern
            if not normalize_host(candidate):
                raise ValueError(f"invalid authorized host pattern: {item!r}")
            cleaned.append(pattern)
        return cleaned

    @field_validator("allow_cidrs")
    @classmethod
    def valid_cidrs(cls, value: list[str]) -> list[str]:
        try:
            return [str(ipaddress.ip_network(item.strip(), strict=False)) for item in value if item.strip()]
        except ValueError as exc:
            raise ValueError(f"invalid allow_cidrs entry: {exc}") from exc

    @model_validator(mode="after")
    def require_authed_role(self):
        if not any(role.level > 0 for role in self.sessions):
            raise ValueError("profile must include at least one authenticated role (level > 0)")
        return self


def _validate_local_write(request: Request) -> None:
    if request.headers.get("x-kestrel-action") != "confirm":
        raise HTTPException(403, "explicit local dashboard action required")
    if request.headers.get("content-type", "").split(";", 1)[0] != "application/json":
        raise HTTPException(415, "application/json is required")
    origin = request.headers.get("origin")
    if origin:
        from urllib.parse import urlsplit

        parsed = urlsplit(origin)
        if parsed.hostname not in {"localhost", "127.0.0.1", "::1"}:
            raise HTTPException(403, "cross-origin dashboard actions are not permitted")


@app.middleware("http")
async def local_dashboard_only(request: Request, call_next):
    remote = request.client.host if request.client else ""
    try:
        is_local = ipaddress.ip_address(remote).is_loopback
    except ValueError:
        is_local = False
    if not is_local:
        return JSONResponse({"detail": "dashboard is available to local clients only"}, 403)
    if request.url.path.startswith("/api/") and settings.dashboard_token:
        auth = request.headers.get("authorization", "")
        supplied = auth[7:] if auth.lower().startswith("bearer ") else ""
        if not hmac.compare_digest(supplied, settings.dashboard_token):
            return JSONResponse({"detail": "authentication required"}, 401)
    return await call_next(request)


@app.get("/api/dashboard")
def dashboard():
    return redact(store.dashboard_summary())


@app.get("/api/scans")
def scans():
    return redact([
        {**_scan_result(scan_data), "counts": store.counts(scan_data["id"])}
        for scan_data in store.scans()
    ])


def _scan_result(scan_data: dict) -> dict:
    result = dict(scan_data)
    result["stage_results"] = json.loads(result.pop("stage_results_json", "{}") or "{}")
    result["scanner_results"] = json.loads(
        result.pop("scanner_results_json", "{}") or "{}"
    )
    scope_info = json.loads(result.get("scope_json") or "{}") if result.get("scope_json") else {}
    result["assessment_mode"] = scope_info.get("assessment_mode") or "full"
    result["target_url"] = scope_info.get("target_url") or (
        ", ".join(scope_info.get("allow") or []) or result.get("scope_file") or ""
    )
    return result


@app.post("/api/scans", status_code=202)
async def start_scan(body: ScanRequest, request: Request):
    _validate_local_write(request)
    try:
        result = await manager.start(body)
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc)) from exc
    except (ValueError, OSError) as exc:
        raise HTTPException(422, str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(409, str(exc)) from exc
    return redact(result)


@app.get("/api/scans/{sid}")
def scan(sid: str = ApiPath(pattern=r"^[A-Za-z0-9_-]{1,64}$")):
    result = store.get_scan(sid)
    if not result:
        raise HTTPException(404)
    return redact({**_scan_result(result), "counts": store.counts(sid),
                   "assets": len(store.assets(sid))})


@app.get("/api/scans/{sid}/status")
def scan_status(sid: str = ApiPath(pattern=r"^[A-Za-z0-9_-]{1,64}$")):
    result = store.get_scan(sid)
    if not result:
        raise HTTPException(404)
    return redact({
        "id": sid, "status": result["status"], "error": result["error"],
        "started": result["started"], "finished": result["finished"],
        "duration_seconds": result["duration_seconds"],
        "current_stage": result["current_stage"],
        "completed_stages": json.loads(result["completed_stages"] or "[]"),
        "completed_tasks": result["completed_tasks"], "total_tasks": result["total_tasks"],
        "stage_results": json.loads(result.get("stage_results_json") or "{}"),
        "scanner_results": json.loads(result.get("scanner_results_json") or "{}"),
        "counts": store.counts(sid),
    })


@app.post("/api/scans/{sid}/cancel")
async def cancel_scan(
    request: Request, sid: str = ApiPath(pattern=r"^[A-Za-z0-9_-]{1,64}$")
):
    _validate_local_write(request)
    try:
        return redact(await manager.cancel(sid))
    except KeyError as exc:
        raise HTTPException(404) from exc
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(409, str(exc)) from exc


@app.get("/api/scans/{sid}/events")
async def scan_events(
    sid: str = ApiPath(pattern=r"^[A-Za-z0-9_-]{1,64}$"),
    after: int = Query(default=0, ge=0),
):
    if not store.get_scan(sid):
        raise HTTPException(404)

    async def stream():
        event_id = after
        while True:
            rows = store.events(sid, event_id, limit=200)
            for item in rows:
                event_id = item["id"]
                data = json.dumps(redact(item["data"]), separators=(",", ":"))
                yield f"id: {event_id}\nevent: {item['type']}\ndata: {data}\n\n"
            scan_data = store.get_scan(sid)
            if scan_data["status"] in TERMINAL_SCAN_STATUSES:
                if not rows:
                    break
            else:
                yield ": heartbeat\n\n"
            await asyncio.sleep(0.5)

    return StreamingResponse(stream(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache",
                                      "X-Accel-Buffering": "no"})


@app.get("/api/scans/{sid}/targets")
def targets(sid: str = ApiPath(pattern=r"^[A-Za-z0-9_-]{1,64}$")):
    if not store.get_scan(sid):
        raise HTTPException(404)
    return redact(store.assets(sid))


@app.get("/api/scans/{sid}/results")
def scan_results(sid: str = ApiPath(pattern=r"^[A-Za-z0-9_-]{1,64}$")):
    payload = build_results_payload(store, sid)
    if not payload:
        raise HTTPException(404)
    return payload


@app.get("/api/scans/{sid}/logs")
def scan_logs(
    sid: str = ApiPath(pattern=r"^[A-Za-z0-9_-]{1,64}$"),
    level: str | None = Query(default=None, pattern=r"^(INFO|WARNING|ERROR)$"),
    q: str | None = Query(default=None, max_length=200),
):
    if not store.get_scan(sid):
        raise HTTPException(404)
    events = store.events(sid, after=0, limit=1000)
    return build_logs(events, level=level, q=q)


@app.get("/api/scans/{sid}/scope")
def scan_scope(sid: str = ApiPath(pattern=r"^[A-Za-z0-9_-]{1,64}$")):
    scan_data = store.get_scan(sid)
    if not scan_data:
        raise HTTPException(404)
    if scan_data.get("scope_json"):
        return json.loads(scan_data["scope_json"])
    try:
        raw = yaml.safe_load(Path(scan_data["scope_file"]).read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as exc:
        raise HTTPException(422, "stored scope file is unavailable or invalid") from exc
    sessions = (raw.get("auth") or {}).get("sessions") or []
    identities = [
        {"name": str(item.get("name") or "session"),
         "level": int(item.get("level") or 0),
         "has_credentials": bool(item.get("headers"))}
        for item in sessions if isinstance(item, dict)
    ]
    return {
        "program": scan_data["program"], "allow": raw.get("allow") or [],
        "deny": raw.get("deny") or [], "allow_cidrs": raw.get("allow_cidrs") or [],
        "identities": identities,
        "login_flows": len((raw.get("auth") or {}).get("login") or []),
    }


@app.get("/api/findings")
def findings(
    scan: str | None = Query(default=None, max_length=64, pattern=r"^[A-Za-z0-9_-]+$"),
    severity: str | None = Query(default=None, pattern=r"^(critical|high|medium|low|info)$"),
    status: str | None = Query(default=None, pattern=r"^(open|reviewed|false_positive|accepted_risk|fixed)$"),
    category: str | None = Query(default=None, max_length=80),
    limit: int = Query(default=1000, ge=1, le=2000),
):
    if scan and not store.get_scan(scan):
        raise HTTPException(404)
    return redact(store.findings(
        scan, severity=severity, status=status, category=category, limit=limit
    ))


@app.get("/api/findings/{fid}")
def finding(fid: int = ApiPath(gt=0)):
    result = store.get(fid)
    if not result:
        raise HTTPException(404)
    return redact(result)


@app.patch("/api/findings/{fid}")
def update_finding(
    request: Request, body: FindingStatusRequest, fid: int = ApiPath(gt=0),
):
    _validate_local_write(request)
    if body.status not in FINDING_STATUSES:
        raise HTTPException(422, "invalid finding status")
    if not store.get(fid):
        raise HTTPException(404)
    store.update(fid, status=body.status)
    return redact(store.get(fid))


def _report_file(sid: str, fmt: str) -> Path:
    scan_data = store.get_scan(sid)
    if not scan_data:
        raise HTTPException(404, "assessment not found")
    findings_data = store.findings(sid)
    generated = datetime.now(timezone.utc).isoformat(timespec="seconds")
    if fmt == "sarif":
        return write(settings.artifacts / "reports" / f"{sid}.sarif", sarif(findings_data))
    if fmt == "json":
        payload = build_results_payload(store, sid)
        return write(settings.artifacts / "reports" / f"{sid}.json", json_report(payload))
    if fmt == "csv":
        return write(settings.artifacts / "reports" / f"{sid}.csv", csv_report(findings_data))
    if fmt == "pdf":
        payload = build_results_payload(store, sid)
        return pdf_report(settings.artifacts / "reports" / f"{sid}.pdf", payload, generated)
    content = render(
        scan_data["program"], sid, findings_data, store.counts(sid),
        generated, metadata=scan_data,
    )
    return write(settings.artifacts / "reports" / f"{sid}.html", content)


@app.get("/api/reports")
def reports():
    return [
        {"scan_id": item["id"], "program": item["program"], "status": item["status"],
         "created": item["created"],
         "html": f"/api/reports/{item['id']}?fmt=html",
         "pdf": f"/api/reports/{item['id']}?fmt=pdf",
         "json": f"/api/reports/{item['id']}?fmt=json",
         "csv": f"/api/reports/{item['id']}?fmt=csv",
         "sarif": f"/api/reports/{item['id']}?fmt=sarif"}
        for item in store.scans()
    ]


@app.get("/api/reports/{sid}")
def report_download(
    sid: str = ApiPath(pattern=r"^[A-Za-z0-9_-]{1,64}$"),
    fmt: str = Query(default="html", pattern=r"^(html|sarif|json|csv|pdf)$"),
):
    path = _report_file(sid, fmt)
    media_types = {
        "sarif": "application/sarif+json",
        "json": "application/json",
        "csv": "text/csv",
        "pdf": "application/pdf",
        "html": "text/html",
    }
    return FileResponse(path, media_type=media_types[fmt], filename=path.name)


@app.get("/api/report/{sid}")
def legacy_report(sid: str = ApiPath(pattern=r"^[A-Za-z0-9_-]{1,64}$")):
    path = _report_file(sid, "html")
    return FileResponse(path, media_type="text/html")


@app.get("/api/system/dependencies")
def dependencies():
    specs = scanner_specs()
    checked = inspect_tools([spec.name for spec in specs], settings)
    return {
        "python": platform.python_version(),
        "kestrel": importlib.metadata.version("kestrel"),
        "sqlite": sqlite3.sqlite_version,
        "tools": [checked[spec.name].as_dict() for spec in specs],
    }


@app.get("/api/system/capabilities")
def capabilities():
    checked = inspect_tools(["sqlmap", "dalfox", "nuclei"], settings)
    exploit_tools = {
        name: {
            "available": checked[name].available,
            "status": checked[name].status,
            "message": checked[name].message,
        }
        for name in ("sqlmap", "dalfox")
    }
    intrusive_enabled = bool(settings.intrusive)
    any_exploit_tool = any(item["available"] for item in exploit_tools.values())
    if not intrusive_enabled:
        intrusive_reason = (
            "Disabled by server policy: set KESTREL_INTRUSIVE=true in .env or environment "
            "and restart KESTREL to allow intrusive checks."
        )
    else:
        intrusive_reason = "Server policy allows intrusive checks when explicitly confirmed per assessment."

    if not intrusive_enabled:
        exploit_reason = (
            "Disabled: requires KESTREL_INTRUSIVE=true, explicit intrusive confirmation, "
            "and at least one exploit integration (sqlmap or dalfox)."
        )
    elif not any_exploit_tool:
        exploit_reason = (
            "Disabled: neither sqlmap nor dalfox is installed/compatible. "
            "Install sqlmap or dalfox and configure its path in .env."
        )
    else:
        exploit_reason = "Available when intrusive mode is explicitly enabled and confirmed."

    profiles = store.auth_profiles()
    return {
        "intrusive_mode": {
            "enabled": intrusive_enabled,
            "env_var": "KESTREL_INTRUSIVE",
            "reason": intrusive_reason,
        },
        "exploit_stage": {
            "enabled": intrusive_enabled and any_exploit_tool,
            "intrusive_enabled": intrusive_enabled,
            "tools_available": any_exploit_tool,
            "tools": exploit_tools,
            "reason": exploit_reason,
        },
        "authenticated_authz": {
            "url_mode_supported": len(profiles) > 0,
            "profiles_count": len(profiles),
            "scope_file_supported": True,
            "vault_supported": True,
            "checks": [
                "authz-unauth", "authz-idor", "authz-enum", "authz-privesc",
                "authz-massassign", "authz-jwt", "authz-tokens",
            ],
            "reason": (
                f"{len(profiles)} approved authentication profile(s) configured in OS vault."
                if profiles else
                "Create an approved authentication profile on the Authentication page (stored in "
                "the OS credential vault) or use a local scope.yaml to run multi-identity checks."
            ),
        },
    }


def _masked_profile(profile: dict) -> dict:
    masked_sessions = []
    for role in profile.get("sessions") or []:
        ref = str(role.get("credential_ref") or "")
        masked_sessions.append({
            "name": role.get("name"),
            "level": role.get("level", 0),
            "header_name": role.get("header_name") or "",
            "credential_ref": ref,
            "has_credentials": bool(ref),
        })
    return redact({
        "id": profile["id"],
        "name": profile["name"],
        "allow": profile["allow"],
        "allow_cidrs": profile["allow_cidrs"],
        "sessions": masked_sessions,
        "created": profile["created"],
        "updated": profile["updated"],
    })


@app.get("/api/auth-profiles")
def list_auth_profiles():
    return [_masked_profile(p) for p in store.auth_profiles()]


@app.post("/api/auth-profiles", status_code=201)
def create_auth_profile(body: AuthProfileRequest, request: Request):
    _validate_local_write(request)
    pid = uuid.uuid4().hex[:12]
    vault_service = f"kestrel-profile-{pid}"
    stored_sessions = []
    stored_accounts = []
    try:
        for role in body.sessions:
            cred_ref = role.credential_ref or ""
            if role.secret:
                store_credential(vault_service, role.name, role.secret)
                stored_accounts.append(role.name)
                cred_ref = credential_reference(vault_service, role.name)
            stored_sessions.append({
                "name": role.name,
                "level": role.level,
                "header_name": role.header_name,
                "credential_ref": cred_ref,
            })
        profile = store.create_auth_profile(
            pid, body.name.strip(), body.allow, body.allow_cidrs, stored_sessions
        )
    except ValueError as exc:
        for acct in stored_accounts:
            try:
                delete_credential(vault_service, acct)
            except Exception:
                pass
        raise HTTPException(422, str(exc)) from exc
    except RuntimeError as exc:
        for acct in stored_accounts:
            try:
                delete_credential(vault_service, acct)
            except Exception:
                pass
        raise HTTPException(422, str(exc)) from exc
    return _masked_profile(profile)


@app.delete("/api/auth-profiles/{pid}")
def remove_auth_profile(
    request: Request, pid: str = ApiPath(pattern=r"^[A-Za-z0-9_-]{1,64}$")
):
    _validate_local_write(request)
    profile = store.get_auth_profile(pid)
    if not profile:
        raise HTTPException(404, "authentication profile not found")
    vault_service = f"kestrel-profile-{pid}"
    for role in profile.get("sessions") or []:
        if role.get("credential_ref", "").startswith(f"keyring://{vault_service}/"):
            try:
                delete_credential(vault_service, str(role.get("name")))
            except Exception:
                pass
    store.delete_auth_profile(pid)
    return {"deleted": pid}


@app.get("/api/system/cli-help")
def cli_help():
    return {
        "commands": [
            {"name": "init", "usage": "kestrel init --program NAME"},
            {"name": "scope", "usage": "kestrel scope HOST"},
            {"name": "scan", "usage": "kestrel scan --scope-file PATH [--stages STAGES]"},
            {"name": "list", "usage": "kestrel list"},
            {"name": "show", "usage": "kestrel show FINDING_ID"},
            {"name": "report", "usage": "kestrel report --fmt html|sarif"},
            {"name": "serve", "usage": "kestrel serve --host 127.0.0.1"},
            {"name": "credentials", "usage": "kestrel credentials set|delete SERVICE ACCOUNT"},
        ]
    }


app.mount("/static", StaticFiles(directory=UI), name="static")


@app.get("/")
def index():
    return FileResponse(UI / "index.html")
