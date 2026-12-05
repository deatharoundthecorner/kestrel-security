from __future__ import annotations

import math
import re
from collections import Counter

from .base import AuthzCheck

NAME = re.compile(r"(?i)(sess|sid|auth|token|jwt|login)")


def entropy(v: str) -> float:
    if not v:
        return 0.0
    c = Counter(v)
    n = len(v)
    return -sum((x / n) * math.log2(x / n) for x in c.values())


class SessionTokenQuality(AuthzCheck):
    name = "authz-tokens"

    async def check(self, t, ctx):
        out = []
        for s in ctx.sessions.authed():
            for h, v in s.headers.items():
                if h.lower() != "cookie":
                    continue
                for pair in str(v).split(";"):
                    if "=" not in pair:
                        continue
                    n, tok = pair.split("=", 1)
                    if not NAME.search(n.strip()):
                        continue
                    tok = tok.strip()
                    bits = entropy(tok) * len(tok)
                    if tok.isdigit() or len(tok) < 16 or bits < 60:
                        masked = (
                            f"{tok[:4]}...({len(tok)} chars)"
                            if len(tok) > 8
                            else f"[REDACTED] ({len(tok)} chars)"
                        )
                        out.append(self.finding(ctx, t, title=f"Predictable token in `{n.strip()}`",
                                                severity="medium", url=t.url,
                                                description=f"{len(tok)} chars, {bits:.0f} bits.",
                                                evidence=f"{n.strip()}={masked}",
                                                remediation="CSPRNG, 128+ bits.",
                                                confidence=0.5, auth_required=True))
        return out
