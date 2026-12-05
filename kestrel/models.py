from __future__ import annotations

import hashlib
import uuid
from enum import IntEnum

from pydantic import BaseModel, Field


class Stage(IntEnum):
    RECON = 1
    PROBE = 2
    PORTS = 3
    DISCOVER = 4
    DETECT = 5
    EXPLOIT = 6


STAGE_NAMES = {s.name.lower(): s for s in Stage}


class Target(BaseModel):
    host: str
    port: int | None = None
    scheme: str = "https"
    path: str = "/"
    recon_only: bool = False

    @property
    def url(self) -> str:
        d = 443 if self.scheme == "https" else 80
        host = (
            f"[{self.host}]"
            if ":" in self.host and not self.host.startswith("[")
            else self.host
        )
        netloc = host if not self.port or self.port == d else f"{host}:{self.port}"
        return f"{self.scheme}://{netloc}{self.path}"


class Finding(BaseModel):
    scan_id: str
    host: str
    title: str
    source: str
    port: int | None = None
    url: str | None = None
    severity: str = "info"
    template_id: str | None = None
    cve: str | None = None
    cvss: float | None = None
    epss: float | None = None
    in_kev: bool = False
    confidence: float = 0.5
    internet_facing: bool = True
    auth_required: bool = False
    state_changing: bool = False
    status: str = "open"
    description: str = ""
    evidence: str = ""
    remediation: str = ""
    raw: dict = Field(default_factory=dict)
    score: float = 0.0
    poc: str | None = None

    def fingerprint(self) -> str:
        k = "|".join([self.host.lower(), str(self.port or ""),
                      (self.template_id or self.title).lower(),
                      (self.url or "").lower(), (self.evidence or "")[:120].lower()])
        return hashlib.sha256(k.encode()).hexdigest()


class Scan(BaseModel):
    id: str = Field(default_factory=lambda: uuid.uuid4().hex[:12])
    program: str = ""
    scope_file: str = ""
    stages: list[str] = Field(default_factory=list)
    intrusive: bool = False
    status: str = "pending"
    error: str | None = None
