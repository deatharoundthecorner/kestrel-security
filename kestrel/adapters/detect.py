from __future__ import annotations

import csv
import io
import json

from ..models import Stage
from .base import Adapter


class Nuclei(Adapter):
    name, stage, timeout = "nuclei", Stage.DETECT, 3600

    def build(self, t, ctx):
        argv = ["nuclei", "-u", t.url, "-jsonl", "-silent",
                "-severity", "info,low,medium,high,critical", "-timeout", "10"]
        if ctx.interactsh:
            argv += ["-iserver", ctx.cfg.interactsh_server]
        if ctx.cfg.intrusive:
            argv += ["-dast", "-fuzz"]
        return argv

    def parse(self, out, t, ctx):
        res = []
        for line in out.splitlines():
            try:
                d = json.loads(line)
            except json.JSONDecodeError:
                continue
            info = d.get("info", {})
            cls = info.get("classification", {}) or {}
            cves = cls.get("cve-id") or []
            res.append(self.finding(
                ctx, t, title=info.get("name", d.get("template-id", "finding")),
                severity=(info.get("severity") or "info").lower(),
                template_id=d.get("template-id"), url=d.get("matched-at"),
                cve=cves[0] if cves else None, cvss=cls.get("cvss-score"),
                description=info.get("description", ""),
                evidence=str(d.get("matched-at", ""))[:500],
                remediation=info.get("remediation", ""), confidence=0.85))
        return res


class Nikto(Adapter):
    name, stage, timeout = "nikto", Stage.DETECT, 1200

    def build(self, t, ctx):
        return ["nikto", "-h", t.url, "-Format", "csv", "-nointeractive",
                "-maxtime", "300s", "-Display", "V"]

    def parse(self, out, t, ctx):
        res = []
        for row in csv.reader(io.StringIO(out)):
            if len(row) >= 7 and row[0].startswith("/"):
                res.append(self.finding(ctx, t, title=f"Nikto: {row[6][:120]}",
                                        severity="low", url=t.url.rstrip("/") + row[0],
                                        evidence=row[6][:400], confidence=0.55))
        return res
