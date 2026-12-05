# KESTREL (`v0.3.0`)

**Assess. Analyse. Secure.**

Python-based web application security assessment framework featuring scope-controlled assessments, security configuration checks, authentication profiles, and automated security reporting.

> **Responsible Use:** KESTREL is intended exclusively for **authorized security assessments** of systems you own or have explicit written permission to test. Loopback, private, link-local, and reserved IP targets require explicit `allow_cidrs` authorization.

---

## Verified Features

| Capability | Status | Details |
|---|---|---|
| **Basic Assessment Mode** | Implemented & Verified | Safe built-in HTTP probe, TLS validation, security headers, HSTS, CORS, cookies, exposed artifacts, dangerous methods, and disclosure checks (no external tools required) |
| **Authenticated Assessment Mode** | Implemented & Verified | Multi-identity AuthZ checks (`UnauthenticatedAccess`, `CrossIdentityIdor`, `SequentialObjectAccess`, `VerticalEscalation`, `JwtAudit`, `SessionTokenQuality`) backed by the OS credential vault (`keyring://`) |
| **Controlled Security Research Lab Mode** | Implemented & Gated | Full pipeline (`recon`, `probe`, `ports`, `discover`, `detect`, gated `exploit`); intrusive checks require `KESTREL_INTRUSIVE=true` + explicit confirmation; external scanners require `KESTREL_ALLOW_EXTERNAL_SCANNERS=true` |
| **Scope & SSRF Guard** | Implemented & Verified | Strict host/URL normalization, wildcard/deny/CIDR checks, DNS pinning (`_ScopedNetworkBackend`), and per-redirect scope revalidation |
| **Assessment Results & Log Viewer** | Implemented & Verified | Executive summary, 6-card severity summary, target info, sortable findings table, separated network services, 8-capability coverage, and sanitized logs |
| **Multi-Format Reporting** | Implemented & Verified | `PDF` (14-section ReportLab), `HTML` (autoescaped), `SARIF` (2.1.0), `CSV`, and `JSON` per assessment |
| **Windows Packaging** | Implemented (Local Build Only) | `START_KESTREL.bat` (source launcher); PyInstaller packaging for `Kestrel-Portable.exe` and `kestrel-cli.exe` (pre-built binaries not yet publicly released) |

---

## Architecture

```text
START_KESTREL.bat / CLI (kestrel/cli.py) / Desktop (kestrel/desktop.py)
  └─> FastAPI Dashboard & REST API (kestrel/api.py + ui/)
        └─> ScanManager (kestrel/scan_service.py)
              ├─> Store (kestrel/store.py — SQLite WAL + auth_profiles)
              └─> Pipeline (kestrel/pipeline.py)
                    ├─> Scope & DNS/SSRF Guard (kestrel/scope.py, kestrel/networking.py)
                    ├─> Orchestrator (kestrel/orchestrator.py + aiolimiter)
                    │     ├─> Built-in Checks (kestrel/checks/, kestrel/checks/authz/)
                    │     └─> External Adapters (kestrel/adapters/ + dependencies.py)
                    ├─> Results & Logs Builder (kestrel/results.py)
                    └─> Report Generators (kestrel/report.py — PDF, HTML, JSON, CSV, SARIF)
```

---

## Assessment Modes

1. **Basic Assessment (`basic`):** Runs safe, non-intrusive built-in checks independently of external binaries.
2. **Authenticated Assessment (`authenticated`):** Adds multi-identity authorization checks using an approved **Authentication Profile** stored in the OS credential vault (`#authentication`).
3. **Controlled Security Research Lab (`lab`):** Enables full pipeline stages; intrusive checks (`KESTREL_INTRUSIVE=true`) and external binaries (`KESTREL_ALLOW_EXTERNAL_SCANNERS=true`) remain disabled by default.

## Report Formats

Every assessment generates isolated, secret-redacted reports in **PDF**, **HTML**, **SARIF 2.1.0**, **CSV**, and **JSON** formats from `#results/<id>` or `#reports`.

---

## Installation & Quick Start

### From Source (Windows PowerShell)

```powershell
cd kestrel
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
python -m kestrel serve --host 127.0.0.1 --port 8080
```

Or double-click `START_KESTREL.bat` in the repository root.

### Portable Windows Distribution

> **Availability Notice:** Pre-built portable Windows binaries (`Kestrel-0.3.0-win64-portable.zip`) are **not yet publicly available** for `v0.3.0-beta.1`. This initial beta is distributed as **source code only** while independent clean-machine Windows testing ([docs/WINDOWS_TESTING_CHECKLIST.md](docs/WINDOWS_TESTING_CHECKLIST.md)) and third-party binary redistribution review are completed.

When built locally, extracting `Kestrel-0.3.0-win64-portable.zip` and running `Kestrel-Portable\Kestrel-Portable.exe` launches the desktop dashboard without requiring a terminal or administrator privileges.

---

## Known Limitations

- **Source-Code-Only Beta:** Pre-built Windows portable binaries are not yet publicly available.
- External scanner integrations (`nmap`, `subfinder`, `naabu`, ProjectDiscovery `httpx`, `katana`, `ffuf`, `nuclei`, `nikto`, `sqlmap`, `dalfox`, `interactsh-client`) are optional, mostly not pre-installed, and disabled by default (`KESTREL_ALLOW_EXTERNAL_SCANNERS=false`) because external binaries resolve DNS and redirects internally.
- Local portable Windows executables are unsigned (Windows SmartScreen may display an "Unknown publisher" prompt on first launch).

---

## Documentation, Contributing & Security

- [User & Operations Guide](docs/USER_GUIDE.md) | [Architecture](docs/ARCHITECTURE.md) | [Release Notes](docs/RELEASE_NOTES.md)
- [Contributing Guidelines](CONTRIBUTING.md)
- [Security Policy & Vulnerability Reporting](SECURITY.md)
- [MIT License](LICENSE) | [Third-Party Notices](THIRD_PARTY_NOTICES.md) | [Dependency Licenses](DEPENDENCY_LICENSES.md) | [SBOM (CycloneDX)](SBOM.cdx.json)
