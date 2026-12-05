from __future__ import annotations

import json
from typing import Any

from .redaction import redact, redact_text

_CONFIG_SOURCES = {"headers", "hsts", "cookies", "methods"}


def classify_finding(finding: dict[str, Any]) -> str:
    severity = str(finding.get("severity") or "info").lower()
    source = str(finding.get("source") or "").lower()
    status = str(finding.get("status") or "open").lower()
    confidence = float(finding.get("confidence") or 0.0)
    if status == "false_positive":
        return "false_positive"
    if severity == "info":
        return "informational"
    if source in _CONFIG_SOURCES:
        return "configuration"
    if confidence < 0.5:
        return "unverified"
    return "confirmed"


def build_logs(
    events: list[dict[str, Any]], *, level: str | None = None, q: str | None = None
) -> list[dict[str, Any]]:
    logs = []
    for event in events:
        etype = str(event.get("type") or "")
        data = event.get("data") or {}
        stage = str(data.get("stage") or "pipeline")
        component = str(data.get("scanner") or etype)
        lvl = "INFO"
        msg = etype.replace("_", " ")

        if etype == "warning":
            lvl = "WARNING"
            component = "console"
            msg = str(data.get("message") or "Warning")
        elif etype == "scanner_result":
            status = str(data.get("status") or "")
            err = str(data.get("error") or "")
            count = int(data.get("result_count") or 0)
            if status == "failed":
                lvl = "ERROR"
                msg = f"{component} failed: {err or 'execution error'}"
            elif status == "unavailable_dependency":
                lvl = "WARNING"
                msg = f"{component} unavailable: {err or 'not installed'}"
            elif status == "skipped":
                lvl = "INFO"
                msg = f"{component} skipped: {err or 'skipped'}"
            else:
                msg = f"{component} completed ({count} result(s))"
        elif etype == "http_probe":
            component = "http-probe"
            stage = "probe"
            msg = (
                f"HTTP {data.get('status_code')} {data.get('final_url') or data.get('url')} "
                f"({data.get('response_time_ms', '—')} ms)"
            )
        elif etype == "tls_status":
            component = "tls"
            stage = "detect"
            msg = f"TLS status: {data.get('status')}"
        elif etype == "scan_failed":
            lvl = "ERROR"
            msg = f"Assessment failed: {data.get('error') or 'unknown error'}"
        elif etype == "scan_cancelled":
            lvl = "WARNING"
            msg = f"Assessment cancelled: {data.get('error') or 'cancelled'}"
        elif etype.startswith("scan_"):
            msg = f"Assessment {data.get('status') or etype.replace('scan_', '')}"
        elif etype.startswith("stage_"):
            msg = f"Stage {stage} {etype.replace('stage_', '')}"
            if "status" in data:
                msg += f" ({data['status']})"
        elif etype == "finding_discovered":
            finding = data.get("finding") or {}
            msg = f"Finding recorded: {finding.get('title', 'finding')} [{finding.get('severity', 'info')}]"
        elif etype == "asset_discovered":
            msg = f"Asset discovered: {data.get('scheme', '')}://{data.get('host', '')}{data.get('path', '')}"

        safe_msg = redact_text(msg)
        if level and lvl != level.upper():
            continue
        if q and q.lower() not in f"{stage} {component} {lvl} {safe_msg}".lower():
            continue
        logs.append({
            "id": event.get("id"),
            "timestamp": event.get("created"),
            "stage": stage,
            "component": component,
            "level": lvl,
            "message": safe_msg,
        })
    return logs


def _coverage_rows(
    scan_data: dict[str, Any],
    stage_results: dict[str, Any],
    scanner_results: dict[str, Any],
    scope_info: dict[str, Any],
) -> list[dict[str, str]]:
    stages_req = [s.strip() for s in str(scan_data.get("stages") or "").split(",") if s.strip()]
    scan_status = str(scan_data.get("status") or "")

    def stage_entry(name: str, label: str, fallback_note: str) -> dict[str, str]:
        if name not in stages_req:
            return {
                "capability": label, "stage": name, "status": "Not applicable",
                "reason": "Stage was not selected for this assessment.",
            }
        res = stage_results.get(name)
        if not res:
            if scan_status == "cancelled":
                return {"capability": label, "stage": name, "status": "Cancelled",
                        "reason": "Assessment was cancelled before this stage completed."}
            return {"capability": label, "stage": name, "status": "Skipped",
                    "reason": fallback_note}
        st = str(res.get("status") or "skipped").replace("_", " ").capitalize()
        reason = res.get("error") or ""
        if not reason:
            if st == "Unavailable dependency":
                reason = "Required external tool is not installed."
            elif st == "Completed":
                reason = f"{res.get('completed_tasks', 0)}/{res.get('total_tasks', 0)} tasks completed."
            else:
                reason = fallback_note
        return {"capability": label, "stage": name, "status": st, "reason": reason}

    rows = [
        stage_entry("recon", "Reconnaissance", "Optional external subdomain enumeration."),
        stage_entry("probe", "HTTP probing", "Built-in HTTP connectivity and metadata probe."),
        stage_entry("ports", "Network service observations", "Optional port and service discovery."),
        stage_entry("discover", "Endpoint discovery", "Optional external crawling and content discovery."),
        stage_entry("detect", "Security configuration checks", "Built-in HTTP security checks."),
    ]
    tls_res = scanner_results.get("tls")
    if "detect" not in stages_req:
        rows.append({"capability": "TLS checks", "stage": "detect", "status": "Not applicable",
                     "reason": "Detect stage was not selected."})
    elif tls_res:
        rows.append({
            "capability": "TLS checks", "stage": "detect",
            "status": str(tls_res.get("status") or "completed").replace("_", " ").capitalize(),
            "reason": tls_res.get("error") or "Built-in TLS certificate and protocol check.",
        })
    else:
        rows.append({"capability": "TLS checks", "stage": "detect", "status": "Skipped",
                     "reason": "TLS check did not execute."})

    identities = scope_info.get("identities") or []
    if not identities or "detect" not in stages_req:
        rows.append({"capability": "Authorization checks", "stage": "detect", "status": "Not applicable",
                     "reason": "No multi-identity authentication profiles configured in scope."})
    else:
        rows.append({"capability": "Authorization checks", "stage": "detect", "status": "Completed",
                     "reason": f"Evaluated with {len(identities)} configured identity profile(s)."})

    rows.append({
        "capability": "Reporting", "stage": "report", "status": "Completed",
        "reason": "On-demand HTML, PDF, JSON, CSV, and SARIF generation available.",
    })
    return rows


def build_results_payload(store, sid: str) -> dict[str, Any] | None:
    scan_data = store.get_scan(sid)
    if not scan_data:
        return None
    stage_results = json.loads(scan_data.get("stage_results_json") or "{}")
    scanner_results = json.loads(scan_data.get("scanner_results_json") or "{}")
    scope_info = json.loads(scan_data.get("scope_json") or "{}") if scan_data.get("scope_json") else {}
    events = store.events(sid, after=0, limit=1000)
    assets = store.assets(sid)
    all_findings = store.findings(sid, limit=2000)

    security_findings = []
    network_services = []
    for item in all_findings:
        enriched = dict(item)
        if enriched.get("source") == "nmap":
            network_services.append({
                "id": enriched["id"],
                "host": enriched["host"],
                "port": enriched["port"],
                "protocol": "tcp",
                "service": enriched.get("evidence") or "unknown",
                "status": "open",
                "evidence": enriched.get("description") or enriched.get("title"),
            })
        else:
            enriched["classification"] = classify_finding(enriched)
            security_findings.append(enriched)

    severity_summary = {k: 0 for k in ("critical", "high", "medium", "low", "info", "unverified")}
    classification_counts = {
        "total": len(security_findings),
        "confirmed": 0,
        "configuration": 0,
        "informational": 0,
        "unverified": 0,
    }
    for f in security_findings:
        if f.get("status") in {"false_positive", "fixed"}:
            continue
        cls = f["classification"]
        if cls in classification_counts:
            classification_counts[cls] += 1
        sev = str(f.get("severity") or "info").lower()
        if cls == "unverified":
            severity_summary["unverified"] += 1
        elif sev in severity_summary:
            severity_summary[sev] += 1

    probe_events = [e["data"] for e in events if e["type"] == "http_probe"]
    tls_events = [e["data"] for e in events if e["type"] == "tls_status"]
    probe = probe_events[-1] if probe_events else {}
    tls = tls_events[-1] if tls_events else {}

    submitted_url = scope_info.get("target_url") or (
        f"{assets[0]['scheme']}://{assets[0]['host']}"
        f"{':' + str(assets[0]['port']) if assets[0].get('port') else ''}"
        f"{assets[0].get('path') or '/'}"
        if assets else "Unavailable"
    )
    target_info = {
        "submitted_url": submitted_url,
        "normalized_url": probe.get("url") or submitted_url,
        "authorized_scope": ", ".join(scope_info.get("allow") or []) or scan_data.get("scope_file") or "Unavailable",
        "http_status": probe.get("status_code") if probe.get("status_code") is not None else "Unavailable",
        "protocol": probe.get("protocol") or (assets[0]["scheme"].upper() if assets else "Unavailable"),
        "tls_status": tls.get("status") or ("Not applicable (HTTP)" if str(probe.get("protocol", "")).upper() == "HTTP" else "Unavailable"),
        "response_time_ms": probe.get("response_time_ms") if probe.get("response_time_ms") is not None else "Unavailable",
        "server": probe.get("server") or "Unavailable",
        "redirect_info": (
            f"Redirected to {probe.get('final_url')}" if probe.get("redirected")
            else ("No redirect" if probe else "Unavailable")
        ),
    }

    coverage = _coverage_rows(scan_data, stage_results, scanner_results, scope_info)
    unavailable_tools = [
        {"name": name, "reason": res.get("error") or "Not installed"}
        for name, res in scanner_results.items()
        if res.get("status") == "unavailable_dependency"
    ]
    limitations = []
    if unavailable_tools:
        limitations.append(
            f"{len(unavailable_tools)} optional external tool(s) were unavailable "
            f"({', '.join(t['name'] for t in unavailable_tools)})."
        )
    if not scan_data.get("intrusive"):
        limitations.append("Intrusive and exploit-stage tests were disabled.")
    if not scope_info.get("identities"):
        limitations.append("No authenticated session profiles were configured; authorization checks did not run.")
    if classification_counts["total"] == 0:
        limitations.append("Zero findings reflects only the executed checks and does not guarantee absence of vulnerabilities.")

    scan_summary = {
        k: v for k, v in scan_data.items()
        if k not in {"stage_results_json", "scanner_results_json", "scope_json"}
    }
    scan_summary["assessment_mode"] = scope_info.get("assessment_mode") or "full"
    scan_summary["target_url"] = submitted_url

    return redact({
        "scan": scan_summary,
        "scope": scope_info,
        "target_info": target_info,
        "counts": classification_counts,
        "severity_summary": severity_summary,
        "security_findings": security_findings,
        "network_services": network_services,
        "coverage": coverage,
        "stage_results": stage_results,
        "scanner_results": scanner_results,
        "unavailable_tools": unavailable_tools,
        "limitations": limitations,
        "logs": build_logs(events),
    })
