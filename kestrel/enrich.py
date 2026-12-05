from __future__ import annotations

import json
import time
from pathlib import Path

import httpx

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS = "https://api.first.org/data/v1/epss"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


class Enricher:
    def __init__(self, cache: Path):
        self.cache = cache
        cache.mkdir(parents=True, exist_ok=True)
        self._kev = None

    async def kev_set(self, client):
        if self._kev is not None:
            return self._kev
        f = self.cache / "kev.json"
        if f.exists() and time.time() - f.stat().st_mtime < 86400:
            data = json.loads(f.read_text())
        else:
            r = await client.get(KEV, timeout=60)
            r.raise_for_status()
            data = r.json()
            f.write_text(json.dumps(data))
        self._kev = {v["cveID"] for v in data.get("vulnerabilities", [])}
        return self._kev

    async def epss(self, client, cve):
        try:
            r = await client.get(EPSS, params={"cve": cve}, timeout=30)
            rows = r.json().get("data", [])
            return float(rows[0]["epss"]) if rows else None
        except (httpx.HTTPError, ValueError, KeyError, IndexError):
            return None
