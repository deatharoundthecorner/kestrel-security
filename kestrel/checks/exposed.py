from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import httpx

from ..scope import OutOfScope
from .base import HttpCheck

WL = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[2])) / "wordlists" / "exposed.txt"
_HTML_RE = re.compile(r"(?is)^\s*(?:<!doctype\s+html|<html\b)")
_ENV_LINE_RE = re.compile(r"(?m)^[A-Za-z_][A-Za-z0-9_]*\s*=")
_SQL_RE = re.compile(r"(?i)\b(?:CREATE\s+TABLE|INSERT\s+INTO|DROP\s+TABLE|ALTER\s+TABLE)\b|--\s*(?:MySQL|PostgreSQL|SQLite)")
_HTACCESS_RE = re.compile(r"(?im)^\s*(?:RewriteEngine|RewriteRule|RewriteCond|AuthType|Deny\s+from|Allow\s+from|Options|Order|Redirect|Header\s+set)\b")


def _is_json_object(body: str, required_keys: tuple[str, ...] = ()) -> bool:
    try:
        parsed = json.loads(body)
    except ValueError:
        return False
    if not isinstance(parsed, dict):
        return False
    if required_keys and not any(key in parsed for key in required_keys):
        return False
    return True


def _matches_artifact(path: str, response: httpx.Response) -> bool:
    content = response.content
    body = response.text[:8000]
    if _HTML_RE.match(body) and path not in {"phpinfo.php", "info.php", "server-status"}:
        return False
    if path == ".git/HEAD":
        return "ref: refs/" in body or bool(re.fullmatch(r"[0-9a-f]{40}\s*", body))
    if path == ".git/config":
        return "[core]" in body
    if path in {".env", ".env.local", ".env.production"}:
        return bool(_ENV_LINE_RE.search(body))
    if path == "config.php.bak":
        return "<?php" in body.lower() or ("$" in body and "=" in body)
    if path == "backup.zip":
        return content.startswith((b"PK\x03\x04", b"PK\x05\x06"))
    if path in {"backup.sql", "db.sql"}:
        return bool(_SQL_RE.search(body))
    if path == ".DS_Store":
        return content.startswith(b"\x00\x00\x00\x01Bud1")
    if path in {"phpinfo.php", "info.php"}:
        return "phpinfo()" in body or "PHP Version" in body
    if path == "server-status":
        return "Apache Server Status" in body or "Server Version:" in body
    if path == "actuator":
        return _is_json_object(body, ("_links",))
    if path == "actuator/env":
        return _is_json_object(body, ("activeProfiles", "propertySources"))
    if path in {"swagger.json", "openapi.json"}:
        return _is_json_object(body, ("swagger", "openapi", "paths"))
    if path == "package.json":
        return _is_json_object(body, ("name", "version", "dependencies", "devDependencies"))
    if path == "config.json":
        return _is_json_object(body)
    if path == ".htaccess":
        return bool(_HTACCESS_RE.search(body))
    return False


_HIGH_PATHS = {
    ".git/HEAD", ".git/config", ".env", ".env.local", ".env.production",
    "config.php.bak", "backup.zip", "backup.sql", "db.sql", "actuator/env",
}
_LOW_PATHS = {"swagger.json", "openapi.json", "package.json"}


class ExposedArtifacts(HttpCheck):
    name = "exposed"

    async def check(self, t, ctx):
        try:
            paths = [p.strip() for p in WL.read_text().splitlines() if p.strip()]
        except OSError:
            return []
        base = t.url.split("?", 1)[0].rstrip("/")
        out = []
        for index, p in enumerate(paths):
            url = f"{base}/{p}"
            try:
                r = await self.fetch(ctx, url)
            except (httpx.ConnectError, httpx.ConnectTimeout):
                if index == 0:
                    raise
                break
            except (httpx.HTTPError, OutOfScope):
                continue
            if r.status_code != 200 or len(r.content) > 2_000_000:
                continue
            if not _matches_artifact(p, r):
                continue
            severity = "high" if p in _HIGH_PATHS else ("low" if p in _LOW_PATHS else "medium")
            out.append(self.finding(
                ctx, t, title=f"Exposed `{p}`", severity=severity, url=url,
                description=f"Sensitive or internal artifact /{p} is publicly readable (HTTP 200).",
                evidence=r.text[:300],
                remediation=f"Restrict public access to /{p} and rotate any exposed secrets.",
                confidence=0.9,
            ))
        return out
