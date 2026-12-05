from __future__ import annotations

import json
from dataclasses import dataclass, field

import httpx

from .credentials import resolve_secrets
from .redaction import redact_text
from .scope import OutOfScope


@dataclass
class Session:
    name: str
    level: int = 0
    headers: dict = field(default_factory=dict)

    @property
    def anonymous(self) -> bool:
        return not self.headers


@dataclass
class SessionSet:
    sessions: list[Session] = field(default_factory=list)

    def __bool__(self) -> bool:
        return len(self.sessions) >= 2

    def higher_than(self, s):
        return [x for x in self.sessions if x.level > s.level]

    def siblings(self, s):
        return [x for x in self.sessions if x.level == s.level and x.name != s.name]

    def differing(self, s):
        return [x for x in self.sessions if x.name != s.name]

    def authed(self):
        return [x for x in self.sessions if not x.anonymous]


def _static(raw):
    sessions = []
    for spec in raw or []:
        if not isinstance(spec, dict):
            continue
        headers = resolve_secrets(spec.get("headers") or {})
        sessions.append(Session(
            str(spec.get("name") or "s"), int(spec.get("level") or 0),
            {str(key): str(value) for key, value in headers.items()},
        ))
    return sessions


def _extract(body: str, path):
    if not path:
        return {}
    try:
        node = json.loads(body)
    except ValueError:
        return {}
    for part in path.split("."):
        if isinstance(node, dict):
            node = node.get(part)
        else:
            return {}
    return {"Authorization": f"Bearer {node}"} if isinstance(node, str) and node else {}


async def resolve(scope, client: httpx.AsyncClient, log) -> SessionSet:
    sessions = _static((scope.auth or {}).get("sessions"))
    for spec in (scope.auth or {}).get("login") or []:
        url = str(spec.get("url") or "")
        if not url:
            log.warning(f"[yellow]login {spec.get('name')}: missing URL[/]")
            continue
        try:
            scope.check(url)
        except OutOfScope as exc:
            log.warning(
                f"[yellow]login {spec.get('name')} is outside scope: "
                f"{redact_text(str(exc))[:300]}[/]"
            )
            continue
        headers = {str(k): str(v) for k, v in (spec.get("headers") or {}).items()}
        headers = {k: str(resolve_secrets(v)) for k, v in headers.items()}
        kw = {"headers": headers, "follow_redirects": True, "timeout": 30}
        if isinstance(spec.get("body"), str):
            kw["content"] = resolve_secrets(spec["body"])
            headers.setdefault("Content-Type", "application/json")
        try:
            r = await client.request(str(spec.get("method") or "POST").upper(), url, **kw)
        except httpx.HTTPError as exc:
            log.warning(f"[yellow]login {spec.get('name')}: {redact_text(str(exc))[:300]}[/]")
            continue
        got = _extract(r.text, spec.get("token_path"))
        if not got and r.cookies:
            got = {"Cookie": "; ".join(f"{k}={v}" for k, v in r.cookies.items())}
        if got:
            sessions.append(Session(str(spec.get("name") or "login"),
                                    int(spec.get("level") or 1), got))
    sessions.sort(key=lambda s: s.level)
    if sessions:
        log.print(f"[dim]authz: {len(sessions)} identities[/]")
    return SessionSet(sessions)
