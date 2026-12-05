from __future__ import annotations

from dataclasses import dataclass, field
from typing import Awaitable, Callable

import httpx
from rich.console import Console

from .auth import SessionSet
from .config import Settings
from .models import Target
from .scope import Scope
from .store import Store


@dataclass
class Context:
    scan_id: str
    cfg: Settings
    scope: Scope
    store: Store
    log: Console
    client: httpx.AsyncClient | None = None
    interactsh: object | None = None
    sessions: SessionSet = field(default_factory=SessionSet)
    progress: Callable[[str, dict], Awaitable[None]] | None = None
    scanner_dependencies: dict = field(default_factory=dict)

    async def emit(self, event_type: str, data: dict | None = None) -> None:
        if self.progress:
            await self.progress(event_type, data or {})

    def ok(self, t) -> bool:
        return self.scope.allows(t.host if isinstance(t, Target) else t)
