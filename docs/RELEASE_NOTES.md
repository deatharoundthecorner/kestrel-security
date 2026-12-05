# KESTREL v0.3.0 Release Notes

## Highlights

- **Three Assessment Modes:** Basic Assessment (built-in safe checks, no external tools required), Authenticated Assessment (OS credential-vault profiles), and Controlled Security Research Lab (full pipeline with gated intrusive/exploit checks).
- **Authentication Profile Management:** Graphical profile manager (`#authentication`) storing secrets in the OS credential vault (`keyring://`) with masked references in SQLite and APIs.
- **Dedicated Assessment Results & Technical Log Viewer:** Per-assessment `#results/<id>` page separating confirmed findings, configuration observations, network service observations, coverage limitations, and sanitized execution logs (`INFO`/`WARNING`/`ERROR`).
- **Five Report Formats:** Per-assessment `PDF` (14-section ReportLab), `HTML`, `SARIF 2.1.0`, `CSV`, and `JSON` exports.
- **Portable Windows Distribution & Launcher:** `START_KESTREL.bat`, `Kestrel-Portable.exe`, and `kestrel-cli.exe`.

## Known Limitations

- Only `nmap` is commonly pre-installed; optional external tools (`subfinder`, `naabu`, ProjectDiscovery `httpx`, `katana`, `ffuf`, `nuclei`, `nikto`, `sqlmap`, `dalfox`, `interactsh-client`) are surfaced on `#dependencies` when missing.
- External scanner binaries perform internal DNS resolution and redirects (pre-validated by KESTREL, not internally DNS-pinned).
- Portable Windows executables are unsigned (Windows SmartScreen may prompt on first run).
