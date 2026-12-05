from __future__ import annotations

import difflib
import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from ..base import HttpCheck

LOGIN = re.compile(r"(?i)type=[\"']password|sign in|log in|forgot password")
ID_SEG = re.compile(r"^(?:\d{1,12}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-"
                    r"[0-9a-f]{12}|[A-Za-z0-9_-]{18,36})$")
ID_PARAM = re.compile(r"(?i)^(id|uid|user_?id|account_?id|order_?id|invoice_?id|"
                      r"customer_?id|doc_?id|file_?id|num|no|key|ref|uuid|guid)$")
ADMIN = ["/admin", "/admin/", "/api/admin", "/manage", "/internal", "/api/internal",
         "/dashboard", "/superuser"]


def similarity(a: str, b: str) -> float:
    return difflib.SequenceMatcher(None, a[:6000], b[:6000]).ratio() if a and b else 0.0


def looks_like_login(text: str) -> bool:
    return bool(LOGIN.search(text[:4000]))


def id_positions(url: str):
    p = urlsplit(url)
    out = []
    for i, s in enumerate(p.path.strip("/").split("/")):
        if s and ID_SEG.match(s):
            out.append(("path", str(i)))
    for k, _ in parse_qsl(p.query):
        if ID_PARAM.match(k):
            out.append(("query", k))
    return out


def _sib(v: str, d: int) -> str:
    if v.isdigit():
        return str(int(v) + d)
    t = v[-1]
    if t.isdigit():
        return v[:-1] + str((int(t) + d) % 10)
    if t.lower() in "abcdef":
        return v[:-1] + "abcdef"[("abcdef".index(t.lower()) + d) % 6]
    return v[:-1] + ("0" if t != "0" else "1")


def mutate(url: str, kind: str, key: str, d: int = 1):
    p = urlsplit(url)
    seg = p.path.strip("/").split("/")
    if kind == "path":
        i = int(key)
        if i >= len(seg):
            return None
        v = seg[i]
        seg[i] = str(int(v) + d) if v.isdigit() else (_sib(v, d) if len(v) >= 8 else "")
        if not seg[i]:
            return None
        return urlunsplit((p.scheme, p.netloc, "/" + "/".join(seg), p.query, ""))
    q = dict(parse_qsl(p.query))
    v = q.get(key)
    if v is None:
        return None
    q[key] = str(int(v) + d) if v.isdigit() else (_sib(v, d) if len(v) >= 8 else "")
    if not q[key]:
        return None
    return urlunsplit((p.scheme, p.netloc, p.path, urlencode(q), ""))


class AuthzCheck(HttpCheck):
    async def as_(self, ctx, url, session, method="GET", **kw):
        h = {"User-Agent": ctx.cfg.user_agent, **session.headers}
        h.update(kw.pop("headers", {}) or {})
        return await ctx.client.request(method, url, headers=h, follow_redirects=True, **kw)
