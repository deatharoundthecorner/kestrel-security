from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path
from urllib.parse import quote, urlsplit

from ..models import Stage, Target
from ..scope import OutOfScope
from .base import Adapter

WL = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[2])) / "wordlists" / "common.txt"


class Ffuf(Adapter):
    name, stage, timeout = "ffuf", Stage.DISCOVER, 1200

    def build(self, t, _ctx):
        self._o = tempfile.NamedTemporaryFile(suffix=".json", delete=False).name
        return ["ffuf", "-u", t.url.rstrip("/") + "/FUZZ", "-w", str(WL),
                "-mc", "200,204,301,302,307,401,403,500",
                "-of", "json", "-o", self._o, "-s"]

    def cleanup(self) -> None:
        output = getattr(self, "_o", None)
        if output:
            Path(output).unlink(missing_ok=True)
            self._o = None

    def parse(self, _out, _t, ctx):
        output_path = Path(self._o)
        try:
            data = json.loads(output_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return []
        finally:
            output_path.unlink(missing_ok=True)

        discovered = []
        seen = set()
        results = data.get("results", []) if isinstance(data, dict) else []
        for item in results:
            if not isinstance(item, dict):
                continue
            url = item.get("url")
            if not isinstance(url, str):
                continue
            inputs = item.get("input")
            fuzz_value = inputs.get("FUZZ") if isinstance(inputs, dict) else None
            if "FUZZ" in url:
                if not isinstance(fuzz_value, str):
                    continue
                url = url.replace("FUZZ", quote(fuzz_value, safe="/:@-._~"))
            if url in seen:
                continue
            seen.add(url)
            try:
                host = ctx.scope.check(url)
                parsed = urlsplit(url)
                scheme = parsed.scheme.lower()
                if scheme not in {"http", "https"} or not parsed.netloc:
                    continue
                port = parsed.port
            except (OutOfScope, ValueError):
                continue
            discovered.append(Target(
                host=host, port=port, scheme=scheme, path=parsed.path or "/",
            ))
        return discovered
