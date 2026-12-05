from __future__ import annotations

import asyncio
import getpass
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from .config import settings
from .console import KestrelConsole
from .credentials import credential_reference, delete_credential, store_credential
from .models import Scan
from .redaction import redact, redact_text
from .scope import OutOfScope, load as load_scope
from .store import Store

app = typer.Typer(add_completion=False, help="Kestrel scanner")
credentials_app = typer.Typer(help="Manage credentials in the operating-system vault.")
app.add_typer(credentials_app, name="credentials")
console = KestrelConsole()

SCOPE = """program: {p}
allow: ["example.com", "*.example.com"]
deny: []
allow_cidrs: []
auth:
  sessions:
    - {name: anon, level: 0}
"""


@app.command()
def init(program: str = "example"):
    """Scaffold scope.yaml and .env."""
    if not Path("scope.yaml").exists():
        Path("scope.yaml").write_text(SCOPE.format(p=program))
        console.print("[green]wrote scope.yaml[/]")
    if not Path(".env").exists():
        Path(".env").write_text("KESTREL_GLOBAL_RPS=5\n")
        console.print("[green]wrote .env[/]")


@app.command("scope")
def scope_check(host: str):
    """Check one host against scope.yaml."""
    try:
        console.print(f"[green]IN SCOPE[/] {load_scope('scope.yaml').check(host)}")
    except OutOfScope as exc:
        console.print(f"[red]OUT OF SCOPE[/] {redact_text(str(exc))}")
        raise typer.Exit(1) from exc


@app.command()
def scan(scope_file: str = "scope.yaml",
         stages: str = "recon,probe,ports,discover,detect",
         intrusive: bool = False, dry_run: bool = False):
    """Run a scan."""
    from .pipeline import run_scan
    settings.dry_run = dry_run
    settings.intrusive = intrusive
    scope = load_scope(scope_file)
    store = Store(settings.db_path)
    lst = [s.strip() for s in stages.split(",") if s.strip()]
    s = Scan(program=scope.program, scope_file=scope_file, stages=lst, intrusive=intrusive)
    store.create_scan(s)
    console.print(f"[cyan]scan {s.id}[/]")
    asyncio.run(run_scan(s.id, scope, settings, store, lst, console))
    console.print(f"[bold]done[/] — {store.counts(s.id)['total']} findings")


@app.command("list")
def list_findings(scan: str = "latest", min_score: float = 0):
    """List findings."""
    store = Store(settings.db_path)
    sid = store.latest_scan()["id"] if scan == "latest" else scan
    t = Table()
    for c in ("id", "score", "sev", "host", "title"):
        t.add_column(c)
    for r in store.findings(sid, min_score=min_score):
        t.add_row(str(r["id"]), str(r["score"]), r["severity"], r["host"],
                  redact_text(r["title"])[:55])
    console.print(t)


@app.command()
def show(fid: int):
    """Show one finding."""
    import json
    r = Store(settings.db_path).get(fid)
    if not r:
        raise typer.Exit(1)
    console.print_json(json.dumps(redact(r), default=str))


@credentials_app.command("set")
def credential_set(service: str, account: str):
    """Store a secret in the operating-system credential vault."""
    secret = getpass.getpass("Secret: ")
    store_credential(service, account, secret)
    console.print(
        f"[green]Stored securely.[/] Use {credential_reference(service, account)} "
        "as the scope configuration value."
    )


@credentials_app.command("delete")
def credential_delete(service: str, account: str):
    """Remove a secret from the operating-system credential vault."""
    delete_credential(service, account)
    console.print("[green]Credential removed.[/]")


@app.command()
def report(scan: str = "latest", fmt: str = "html"):
    """Render a report."""
    from datetime import datetime, timezone
    from .report import render, sarif, write
    store = Store(settings.db_path)
    sid = store.latest_scan()["id"] if scan == "latest" else scan
    if fmt == "sarif":
        p = write(settings.artifacts / f"{sid}.sarif", sarif(store.findings(sid)))
    else:
        meta = store.get_scan(sid)
        p = write(settings.artifacts / f"{sid}.html",
                  render(meta["program"], sid, store.findings(sid), store.counts(sid),
                         datetime.now(timezone.utc).isoformat(timespec="seconds")))
    console.print(f"[green]wrote {p}[/]")


@app.command()
def serve(host: str = "127.0.0.1", port: int = 8080):
    """Run the dashboard."""
    import uvicorn
    uvicorn.run("kestrel.api:app", host=host, port=port)


if __name__ == "__main__":
    app()
