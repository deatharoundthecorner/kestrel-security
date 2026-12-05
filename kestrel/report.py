from __future__ import annotations

import csv
import io
import json
from pathlib import Path
from xml.sax.saxutils import escape

from jinja2 import Template

from .redaction import redact, redact_text

TPL = """<!doctype html><html><head><meta charset="utf-8"><title>{{ program }}</title>
<style>body{font:14px/1.6 system-ui;max-width:900px;margin:40px auto;padding:0 20px}
.critical{color:#b91c1c}.high{color:#c2410c}.medium{color:#a16207}
.f{border:1px solid #e5e7eb;border-radius:8px;padding:16px;margin:16px 0}
body{color:#172033}.meta,.stats{padding:14px;background:#f1f5f9;border-radius:8px}
.stats{display:flex;gap:18px;flex-wrap:wrap;margin:16px 0}
pre{background:#f8f8f8;padding:10px;font-size:12px;white-space:pre-wrap}
</style></head><body>
<h1>{{ program }} — security assessment</h1>
<div class="meta"><p>Scan {{ scan_id }} · {{ generated }} · status {{ metadata.get('status','unknown') }}</p>
<p>Scope file: {{ metadata.get('scope_file','not recorded') }}</p>
<p>Started: {{ metadata.get('started','not recorded') }} · Finished: {{ metadata.get('finished','not recorded') }}</p>
<p>Stages: {{ metadata.get('stages','not recorded') }}</p>
{% if metadata.get('error') %}<p><b>Notes / errors:</b> {{ metadata.get('error') }}</p>{% endif %}</div>
<div class="stats"><b>{{ total }} findings</b>
{% for severity,count in counts.items() if severity != 'total' %}
<span class="{{ severity }}">{{ severity|upper }} {{ count }}</span>
{% endfor %}</div>
{% if total == 0 %}<p>No findings were recorded for the executed checks. A zero-finding result reflects only the checks that ran and does not guarantee the target is free of vulnerabilities.</p>{% endif %}
{% for f in findings %}<div class="f"><h3 class="{{ f.severity }}">[{{ f.severity|upper }}] {{ f.title }}</h3>
<p>{{ f.host }}{% if f.url %} · {{ f.url }}{% endif %} · score {{ f.score }}</p>
<p>{{ f.description }}</p><p>Confidence: {{ f.confidence }} · Status: {{ f.status }}
{% if f.cvss is not none %} · CVSS: {{ f.cvss }}{% endif %}</p>
<p>Detection method: {{ f.source }}{% if f.cve %} · CVE: {{ f.cve }}{% endif %}</p>
{% if f.evidence %}<pre>{{ f.evidence }}</pre>{% endif %}
<p><b>Remediation:</b> {{ f.remediation }}</p></div>{% endfor %}</body></html>"""


def render(program, scan_id, findings, counts, generated, metadata=None):
    findings = redact(findings)
    program = redact(program)
    return Template(TPL, autoescape=True).render(program=program, scan_id=scan_id,
                                                 findings=findings, counts=counts,
                                                 total=counts.get("total", 0),
                                                 generated=generated,
                                                 metadata=metadata or {})


def sarif(findings):
    findings = redact(findings)
    res = [{"ruleId": f["template_id"] or f["title"][:60].replace(" ", "-"),
            "level": {"critical": "error", "high": "error", "medium": "warning"}.get(
                f["severity"], "note"),
            "message": {"text": f"{f['title']} — {f.get('evidence') or ''}"[:900]},
            "locations": [{"physicalLocation": {"artifactLocation":
                           {"uri": f.get("url") or f["host"]}}}]} for f in findings]
    return json.dumps({"version": "2.1.0",
                       "runs": [{"tool": {"driver": {"name": "kestrel"}}, "results": res}]},
                      indent=2)


def write(p: Path, c: str) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(c, encoding="utf-8")
    return p


def json_report(payload: dict) -> str:
    return json.dumps(redact(payload), indent=2, default=str)


def csv_report(findings: list[dict]) -> str:
    findings = redact(findings)
    buf = io.StringIO()
    fields = [
        "id", "host", "port", "url", "title", "severity", "confidence",
        "source", "status", "evidence", "remediation", "cve", "cvss", "created",
    ]
    writer = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    for row in findings:
        writer.writerow({k: row.get(k, "") for k in fields})
    return buf.getvalue()


def pdf_report(path: Path, payload: dict, generated: str) -> Path:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import inch
    from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    safe = redact(payload)
    scan = safe.get("scan") or {}
    target_info = safe.get("target_info") or {}
    counts = safe.get("counts") or {}
    sev = safe.get("severity_summary") or {}
    sec_findings = safe.get("security_findings") or []
    net_services = safe.get("network_services") or []
    coverage = safe.get("coverage") or []
    unavailable = safe.get("unavailable_tools") or []
    limitations = safe.get("limitations") or []

    path.parent.mkdir(parents=True, exist_ok=True)
    doc = SimpleDocTemplate(
        str(path), pagesize=letter,
        leftMargin=0.65 * inch, rightMargin=0.65 * inch,
        topMargin=0.65 * inch, bottomMargin=0.65 * inch,
        title=f"KESTREL Security Assessment - {scan.get('id', '')}",
    )
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("KTitle", parent=styles["Title"], fontSize=22, spaceAfter=12, textColor=colors.HexColor("#0f172a"))
    h2 = ParagraphStyle("KH2", parent=styles["Heading2"], fontSize=13, spaceBefore=12, spaceAfter=6, textColor=colors.HexColor("#1e293b"))
    body = ParagraphStyle("KBody", parent=styles["BodyText"], fontSize=9.5, leading=13, spaceAfter=4)
    small = ParagraphStyle("KSmall", parent=styles["BodyText"], fontSize=8.5, leading=11, textColor=colors.HexColor("#334155"))

    def p(text, style=body):
        return Paragraph(escape(redact_text(str(text or "—"))), style)

    def kv_table(rows):
        tbl = Table([[p(k, small), p(v, small)] for k, v in rows], colWidths=[1.8 * inch, 5.2 * inch])
        tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f1f5f9")),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("PADDING", (0, 0), (-1, -1), 5),
        ]))
        return tbl

    story = []
    # 1. Cover Page
    story.append(Spacer(1, 1.2 * inch))
    story.append(p("KESTREL Security Assessment Report", title_style))
    story.append(Spacer(1, 0.2 * inch))
    story.append(kv_table([
        ("Assessment ID", scan.get("id")),
        ("Program / Name", scan.get("program") or "URL Assessment"),
        ("Target URL", target_info.get("submitted_url")),
        ("Assessment Mode", str(scan.get("assessment_mode", "full")).upper()),
        ("Status", scan.get("status")),
        ("Generated (UTC)", generated),
        ("Authorization", "Authorized security assessment report. Confidential."),
    ]))
    story.append(PageBreak())

    # 2. Executive Summary
    story.append(p("1. Executive Summary", h2))
    story.append(kv_table([
        ("Assessment ID", scan.get("id")),
        ("Start Time", scan.get("started") or scan.get("created")),
        ("Completion Time", scan.get("finished") or "In progress / N/A"),
        ("Duration", f"{scan.get('duration_seconds')}s" if scan.get("duration_seconds") is not None else "N/A"),
        ("Status", scan.get("status")),
        ("Security Findings", counts.get("total", 0)),
        ("Confirmed / Config / Info / Unverified",
         f"{counts.get('confirmed', 0)} / {counts.get('configuration', 0)} / {counts.get('informational', 0)} / {counts.get('unverified', 0)}"),
        ("Network Service Observations", len(net_services)),
    ]))

    # 3. Target and Authorized Scope
    story.append(p("2. Target and Authorized Scope", h2))
    story.append(kv_table([
        ("Submitted URL", target_info.get("submitted_url")),
        ("Normalized URL", target_info.get("normalized_url")),
        ("Authorized Scope", target_info.get("authorized_scope")),
        ("HTTP Status", target_info.get("http_status")),
        ("Protocol", target_info.get("protocol")),
        ("TLS Certificate Status", target_info.get("tls_status")),
        ("Response Time", f"{target_info.get('response_time_ms')} ms" if target_info.get("response_time_ms") != "Unavailable" else "Unavailable"),
        ("Server Header", target_info.get("server")),
        ("Redirect Information", target_info.get("redirect_info")),
    ]))

    # 4. Assessment Methodology
    story.append(p("3. Assessment Methodology", h2))
    story.append(p(
        f"KESTREL executed in {scan.get('assessment_mode', 'full')} mode with intrusive testing "
        f"{'enabled' if scan.get('intrusive') else 'disabled'}. Scope validation, DNS pinning, "
        "TLS verification, and redirect destination checks were enforced by the built-in HTTP client."
    ))

    # 5. Severity Distribution
    story.append(p("4. Severity Distribution (Security Findings)", h2))
    story.append(kv_table([
        ("Critical", sev.get("critical", 0)),
        ("High", sev.get("high", 0)),
        ("Medium", sev.get("medium", 0)),
        ("Low", sev.get("low", 0)),
        ("Informational", sev.get("info", 0)),
        ("Unverified", sev.get("unverified", 0)),
    ]))

    # 6, 7, 9. Security Findings, Supporting Evidence & Recommended Remediation
    story.append(p("5. Security Findings, Supporting Evidence & Remediation", h2))
    if not sec_findings:
        story.append(p("No security findings were recorded for the executed checks."))
    else:
        for idx, item in enumerate(sec_findings, start=1):
            story.append(p(
                f"5.{idx} [{str(item.get('severity', 'info')).upper()}] {item.get('title')} "
                f"({item.get('classification', 'finding')}, status: {item.get('status', 'open')})"
            ))
            impact = (
                "Weakens defense-in-depth browser or transport protections."
                if item.get("classification") == "configuration"
                else "May expose sensitive data or weaken application security controls."
            )
            story.append(kv_table([
                ("Affected Resource", item.get("url") or item.get("host")),
                ("Detection Method", item.get("source")),
                ("Confidence", f"{round(float(item.get('confidence') or 0) * 100)}%"),
                ("Description", item.get("description") or "N/A"),
                ("Evidence", (item.get("evidence") or "N/A")[:500]),
                ("Potential Impact", impact),
                ("Remediation", item.get("remediation") or "Review and harden configuration."),
            ]))
            story.append(Spacer(1, 6))

    # 8. Network Observations
    story.append(p("6. Network Observations", h2))
    if not net_services:
        story.append(p("No network service observations were recorded."))
    else:
        net_rows = [[p("Host", small), p("Port", small), p("Proto", small), p("Service", small), p("Status", small)]]
        for svc in net_services:
            net_rows.append([
                p(svc.get("host"), small), p(svc.get("port"), small),
                p(svc.get("protocol"), small), p(svc.get("service"), small), p(svc.get("status"), small),
            ])
        net_tbl = Table(net_rows, colWidths=[1.8 * inch, 0.8 * inch, 0.8 * inch, 2.2 * inch, 1.4 * inch])
        net_tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2e8f0")),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ("PADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(net_tbl)

    # 10. Assessment Coverage
    story.append(p("7. Assessment Coverage", h2))
    cov_rows = [[p("Capability", small), p("Status", small), p("Details", small)]]
    for row in coverage:
        cov_rows.append([p(row.get("capability"), small), p(row.get("status"), small), p(row.get("reason"), small)])
    cov_tbl = Table(cov_rows, colWidths=[2.0 * inch, 1.5 * inch, 3.5 * inch])
    cov_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2e8f0")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("PADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(cov_tbl)

    # 11. Unavailable Checks
    story.append(p("8. Unavailable Checks & External Integrations", h2))
    if not unavailable:
        story.append(p("All requested integrations were available."))
    else:
        for tool in unavailable:
            story.append(p(f"• {tool.get('name')}: {tool.get('reason')}"))

    # 12. Limitations
    story.append(p("9. Limitations", h2))
    if not limitations:
        story.append(p("No additional coverage limitations recorded."))
    else:
        for lim in limitations:
            story.append(p(f"• {lim}"))

    # 13. Conclusion
    story.append(p("10. Conclusion", h2))
    story.append(p(
        f"Assessment {scan.get('id')} concluded with status '{scan.get('status')}'. "
        f"Recorded {counts.get('total', 0)} security finding(s) and {len(net_services)} network observation(s). "
        "Prioritize remediation of confirmed high/medium findings and security configuration gaps."
    ))

    doc.build(story)
    return path
