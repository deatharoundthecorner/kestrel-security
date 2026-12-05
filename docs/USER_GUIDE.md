# KESTREL User & Operations Guide

## 1. Installation

### Option A — Source / Virtual Environment (Windows PowerShell)

```powershell
cd <PROJECT_ROOT>
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

- **Required dependencies:** `typer`, `rich`, `httpx`, `httpcore`, `fastapi`, `uvicorn[standard]`, `jinja2`, `pydantic`, `pydantic-settings`, `python-dotenv`, `pyyaml`, `aiolimiter`, `keyring`, `reportlab`.
- **Optional dependencies:**
  - `.[desktop]`: `PySide6` (native desktop window)
  - `.[build]`: `pyinstaller` (Windows packaging)
  - `.[dev]`: `pytest`, `pytest-asyncio`, `trustme`, `pypdf`, `PyMuPDF`
  - **External binaries (optional):** `nmap`, `subfinder`, `naabu`, ProjectDiscovery `httpx`, `katana`, `ffuf`, `nuclei`, `nikto`, `sqlmap`, `dalfox`, `interactsh-client`.

### Option B — Windows Launcher (`START_KESTREL.bat`)

Double-click `START_KESTREL.bat` in the project root. It selects `.venv\Scripts\python.exe` (or system Python 3.11+), checks dependencies, verifies port `8080` is free, starts KESTREL on `http://127.0.0.1:8080`, and opens your browser.

### Option C — Portable Windows Application (`dist\Kestrel-Portable\`)

Run `Kestrel-Portable\Kestrel-Desktop.exe` directly without a terminal or administrator privileges. Local databases and reports are stored in `%LOCALAPPDATA%\Kestrel`.

---

## 2. Assessment Modes

1. **Basic Assessment (`basic`):**
   - Safe, non-intrusive built-in HTTP probing, TLS validation, headers, cookies, CORS, exposed artifacts, dangerous methods, and disclosure checks.
   - Requires only an authorized `http(s)://` URL (+ CIDR for local/private targets). No external tools required.
2. **Authenticated Assessment (`authenticated`):**
   - Runs built-in checks plus multi-identity authorization checks (`UnauthenticatedAccess`, `CrossIdentityIdor`, `SequentialObjectAccess`, `VerticalEscalation`, `JwtAudit`, `SessionTokenQuality`).
   - Requires an approved **Authentication Profile** created on `#authentication` (secrets stored in the OS credential vault).
3. **Controlled Security Research Lab (`lab`):**
   - Full pipeline including optional external integrations (`recon`, `ports`, `discover`, `detect`) and gated intrusive/exploit validation (`KESTREL_INTRUSIVE=true` + explicit confirmation + `sqlmap`/`dalfox`).

---

## 3. External Integration Matrix

| Tool | Stage | Scope Guarantee | Local Status | Notes |
|---|---|---|---|---|
| `nmap` | `ports` | Pre-validated host | Available (`7.95`) | Open ports reported separately under Network Services |
| `httpx` | `probe` | Pre-validated URL | Collision / Missing | Python `httpx` CLI is rejected; requires ProjectDiscovery `httpx` v1 |
| `subfinder` | `recon` | Pre-validated root | Missing (optional) | Subdomain discovery |
| `naabu` | `ports` | Pre-validated host | Missing (optional) | Fast port discovery |
| `katana` | `discover` | Pre-validated URL | Missing (optional) | Web crawling |
| `ffuf` | `discover` | Pre-validated URL | Missing (optional) | Content discovery (results stored as scoped assets) |
| `nuclei` | `detect` | Pre-validated URL | Missing (optional) | Template detection (`-dast -fuzz` requires `KESTREL_INTRUSIVE=true`) |
| `nikto` | `detect` | Pre-validated URL | Missing (optional) | Requires Strawberry Perl + `nikto.pl` |
| `sqlmap` | `exploit` | Pre-validated URL | Missing (disabled) | Intrusive; requires `KESTREL_INTRUSIVE=true` |
| `dalfox` | `exploit` | Pre-validated URL | Missing (disabled) | Intrusive; requires `KESTREL_INTRUSIVE=true` |
| `interactsh` | OAST | Optional callback | Missing (optional) | Out-of-band callback client |

---

## 4. Reporting

Every assessment supports 5 isolated, redacted export formats from `#results/<id>` or `#reports`:
- **PDF:** 14-section report (cover page, executive summary, target info, scope, methodology, severity distribution, findings, evidence, impact, remediation, network observations, coverage, limitations, conclusion).
- **HTML:** Standalone autoescaped report.
- **SARIF:** SARIF 2.1.0 JSON for CI/CD code scanning integration.
- **CSV / JSON:** Machine-readable exports for spreadsheet or pipeline ingestion.

---

## 5. Troubleshooting & Known Limitations

- **Port 8080 already in use:** Stop the existing process or inspect with `netstat -ano | findstr :8080`.
- **Private/loopback URL rejected (`422`):** Add the matching CIDR (e.g. `127.0.0.1/32`) in **Authorized private IP ranges**.
- **Python HTTPX vs ProjectDiscovery HTTPX:** Set `KESTREL_HTTPX_PATH` in `.env` to ProjectDiscovery's `httpx.exe` binary.
- **Known Limitations:** External scanner binaries perform internal DNS resolution and redirects (pre-validated by KESTREL, not internally DNS-pinned).
- **Release Checklist:** Verify `.venv` `pip check`, `compileall`, `node --check ui/app.js`, full `pytest`, secret scan, clean `.gitignore`, and portable build test before tagging a release.
