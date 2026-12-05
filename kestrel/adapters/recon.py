from __future__ import annotations

import json
import xml.etree.ElementTree as ET

from ..models import Stage, Target
from ..scope import OutOfScope
from .base import Adapter


class Subfinder(Adapter):
    name, stage = "subfinder", Stage.RECON

    def build(self, t, ctx):
        return ["subfinder", "-d", t.host, "-silent", "-json"]

    def parse(self, out, t, ctx):
        found = []
        for line in out.splitlines():
            try:
                host = json.loads(line).get("host", "")
            except json.JSONDecodeError:
                continue
            try:
                found.append(Target(host=ctx.scope.check(host), scheme=t.scheme))
            except OutOfScope:
                pass
        return found


class Naabu(Adapter):
    name, stage = "naabu", Stage.PORTS

    def build(self, t, ctx):
        return ["naabu", "-host", t.host, "-json", "-silent", "-top-ports", "1000"]

    def parse(self, out, t, ctx):
        found = []
        for line in out.splitlines():
            try:
                port = json.loads(line).get("port")
            except json.JSONDecodeError:
                continue
            if port:
                found.append(Target(host=t.host, port=int(port),
                                    scheme="https" if port in (443, 8443) else "http"))
        return found


class Nmap(Adapter):
    name, stage, timeout = "nmap", Stage.PORTS, 900

    def build(self, t, ctx):
        return ["nmap", "-sV", "-Pn", "--top-ports", "200", "-oX", "-", t.host]

    def parse(self, out, t, ctx):
        res = []
        try:
            root = ET.fromstring(out)
        except ET.ParseError:
            return res
        for port in root.iter("port"):
            st = port.find("state")
            if st is None or st.get("state") != "open":
                continue
            svc = port.find("service")
            label = svc.get("name", "unknown") if svc is not None else "unknown"
            res.append(self.finding(ctx, t, title=f"Open port {port.get('portid')} ({label})",
                                    severity="info", port=int(port.get("portid")),
                                    description=f"Exposed service {label}",
                                    evidence=label, confidence=0.9))
        return res
