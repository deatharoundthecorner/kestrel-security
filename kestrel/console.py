from __future__ import annotations

import re

from rich.console import Console
from rich.text import Text

from .redaction import redact_text
from .store import Store


class KestrelConsole(Console):
    def __init__(self, store: Store | None = None, scan_id: str | None = None,
                 *, quiet: bool = False):
        super().__init__(quiet=quiet)
        self.store = store
        self.scan_id = scan_id
        self.quiet_output = quiet

    def warning(self, message) -> None:
        self._emit("warning", message)

    def debug(self, message) -> None:
        self._emit("debug", message)

    def _emit(self, event_type: str, message) -> None:
        text = str(message)
        if self.store and self.scan_id and event_type == "warning":
            safe = redact_text(re.sub(r"\[[^\]]+\]", "", text))[:1000]
            self.store.add_event(self.scan_id, event_type, {"message": safe})
        if not self.quiet_output:
            self.print(Text.from_markup(text))
