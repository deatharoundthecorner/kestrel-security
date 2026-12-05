# KESTREL Architecture

KESTREL is a modular, scope-guarded web application security assessment framework built with Python, FastAPI, HTTPX, Pydantic, and SQLite.

## High-Level Module Map

```text
START_KESTREL.bat / CLI (kestrel/cli.py) / Desktop (kestrel/desktop.py)
  └─> FastAPI Dashboard & REST API (kestrel/api.py + ui/index.html, ui/app.js)
        └─> ScanManager (kestrel/scan_service.py)
              ├─> Store (kestrel/store.py — SQLite WAL)
              └─> Pipeline (kestrel/pipeline.py)
                    ├─> Scope & DNS/SSRF Guard (kestrel/scope.py, kestrel/networking.py)
                    ├─> Orchestrator (kestrel/orchestrator.py + aiolimiter)
                    │     ├─> Built-in Checks (kestrel/checks/*.py, kestrel/checks/authz/*.py)
                    │     └─> External Adapters (kestrel/adapters/*.py + dependencies.py)
                    ├─> Results & Logs Builder (kestrel/results.py)
                    ├─> Enrichment & Scoring (kestrel/enrich.py, kestrel/score.py)
                    ├─> Optional AI Triage & PoC (kestrel/agent.py, kestrel/poc.py)
                    └─> Report Generators (kestrel/report.py — PDF, HTML, JSON, CSV, SARIF)
```

## How KESTREL Differs from Individual Security Tools

Individual scanners (such as `nmap`, `nuclei`, or `ffuf`) operate independently with separate CLI flags, output formats, and no shared scope or credential boundary. KESTREL provides:

1. **Unified Scope & SSRF Enforcement:** Every built-in HTTP request and redirect is validated against `Scope`, DNS-pinned, and rate-limited (`aiolimiter`).
2. **Built-in Safe Assessment Engine:** Operates out of the box without requiring external binaries (`HttpProbe`, security headers, HSTS, CORS, cookies, TLS, exposed artifacts, dangerous methods, disclosure, and multi-identity AuthZ checks).
3. **Credential Vault Isolation:** Test-account secrets stay in the OS credential vault (`keyring://`), redacted from logs, UI, and reports.
4. **Structured Results & Multi-Format Reporting:** Separates confirmed findings, configuration observations, network service observations, coverage limitations, and sanitized execution logs into a dedicated results page and 5 report formats (`PDF`, `HTML`, `JSON`, `CSV`, `SARIF`).
