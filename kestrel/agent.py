from __future__ import annotations

import asyncio
import json

import httpx

from .networking import create_ssl_context
from .redaction import redact

PROMPT = """Triage this finding. JSON only:
{"verdict":"true_positive|false_positive|needs_manual","confidence":0.0,
"fp_reason":null,"severity_override":null,"chain_notes":null}
Be skeptical.

FINDING:
"""


class TriageAgent:
    def __init__(self, cfg):
        self.cfg = cfg

    @property
    def enabled(self) -> bool:
        return bool(self.cfg.llm_api_key and self.cfg.llm_model)

    async def triage(self, findings):
        if not self.enabled or not findings:
            return
        async with httpx.AsyncClient(verify=create_ssl_context(self.cfg.ca_bundle)) as c:
            for b in [findings[i:i + 10] for i in range(0, len(findings), 10)]:
                await asyncio.gather(*[self._one(c, f) for f in b])

    async def _one(self, c, f):
        payload = redact({
            "title": f.title, "severity": f.severity, "source": f.source,
            "url": f.url, "description": f.description, "evidence": f.evidence[:800],
        })
        for attempt in range(2):
            try:
                r = await c.post(self.cfg.llm_base_url.rstrip("/") + "/chat/completions",
                                 headers={"Authorization": f"Bearer {self.cfg.llm_api_key}"},
                                 json={"model": self.cfg.llm_model, "temperature": 0.1,
                                       "response_format": {"type": "json_object"},
                                       "messages": [{"role": "user",
                                                     "content": PROMPT + json.dumps(payload)}]},
                                 timeout=90)
                r.raise_for_status()
                res = json.loads(r.json()["choices"][0]["message"]["content"])
                break
            except (httpx.HTTPError, ValueError, KeyError):
                if attempt == 1:
                    return
        else:
            return
        if res.get("verdict") == "false_positive":
            f.status = "false_positive"
        if res.get("severity_override"):
            f.severity = res["severity_override"]
        if res.get("confidence") is not None:
            f.confidence = float(res["confidence"])
