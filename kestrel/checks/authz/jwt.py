from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import re
import sys
import time
from pathlib import Path

from .base import AuthzCheck, looks_like_login, similarity
from ...redaction import redact_text

WL = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[3])) / "wordlists" / "jwt-secrets.txt"
JWT = re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*")


def d64(v: str) -> bytes:
    return base64.urlsafe_b64decode(v + "=" * (-len(v) % 4))


def e64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def decode(tok: str):
    try:
        h, p, _ = tok.split(".")
        return json.loads(d64(h)), json.loads(d64(p))
    except (ValueError, KeyError):
        return None


def forge(payload: dict, secret=None, alg="HS256") -> str:
    hdr = {"alg": "none" if alg == "none" else alg, "typ": "JWT"}
    h = e64(json.dumps(hdr, separators=(",", ":")).encode())
    b = e64(json.dumps(payload, separators=(",", ":")).encode())
    if alg == "none":
        return f"{h}.{b}."
    sig = hmac.new((secret or "").encode(), f"{h}.{b}".encode(), hashlib.sha256).digest()
    return f"{h}.{b}.{e64(sig)}"


class JwtAudit(AuthzCheck):
    name = "authz-jwt"

    async def check(self, t, ctx):
        toks = [m for s in ctx.sessions.sessions
                for v in s.headers.values() for m in JWT.findall(str(v))]
        if not toks:
            return []
        tok = toks[0]
        dec = decode(tok)
        if not dec:
            return []
        hdr, payload = dec
        bl = await self.as_(ctx, t.url, ctx.sessions.authed()[0])
        if bl.status_code != 200 or looks_like_login(bl.text):
            return []
        out = []
        if "exp" not in payload:
            out.append(self._f(ctx, t, "JWT has no `exp`", "low", "Token never expires."))
        if "aud" not in payload:
            out.append(self._f(ctx, t, "JWT has no `aud`", "info", "Audience unchecked."))
        if str(hdr.get("alg", "")).lower() != "none":
            f = forge({**payload, "exp": int(time.time()) + 3600}, alg="none")
            r = await self._with(ctx, t.url, f)
            if r and r.status_code == 200 and similarity(bl.text, r.text) > 0.6:
                out.append(self._f(ctx, t, "JWT `alg:none` accepted", "critical",
                                   "Unsigned tokens accepted.", 0.9))
        secret = self._crack(tok)
        if secret:
            f = forge({**payload, "role": "admin", "is_admin": True,
                       "exp": int(time.time()) + 3600}, secret=secret)
            r = await self._with(ctx, t.url, f)
            ok = bool(r and r.status_code == 200 and not looks_like_login(r.text))
            out.append(self._f(ctx, t, "JWT signing key is weak"
                               + (" — forgery accepted" if ok else ""),
                               "critical" if ok else "high",
                               "A known weak signing key matched; secret value withheld.",
                               0.95 if ok else 0.7))
        return out

    async def _with(self, ctx, url, tok):
        try:
            return await ctx.client.get(url, headers={"Authorization": f"Bearer {tok}"},
                                        follow_redirects=True)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            ctx.log.warning(f"[yellow]JWT request failed: {redact_text(str(exc))[:300]}[/]")
            return None

    def _crack(self, tok):
        try:
            h, b, s = tok.split(".")
        except ValueError:
            return None
        sig = d64(s)
        try:
            words = [w.strip() for w in WL.read_text().splitlines() if w.strip()]
        except OSError:
            words = ["secret", "password"]
        for w in words:
            if hmac.compare_digest(hmac.new(w.encode(), f"{h}.{b}".encode(),
                                            hashlib.sha256).digest(), sig):
                return w
        return None

    def _f(self, ctx, t, title, sev, desc, conf=0.6):
        return self.finding(ctx, t, title=title, severity=sev, url=t.url,
                            description=desc, evidence="JWT material withheld from stored evidence.",
                            remediation="Use a strong secret; pin the algorithm.",
                            confidence=conf, auth_required=True)
