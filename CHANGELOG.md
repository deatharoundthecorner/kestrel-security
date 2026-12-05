# Changelog

## 0.3.0

### Phase 2

- Added a compatible `aiolimiter` dependency range.
- Added a reproducible pytest/pytest-asyncio development setup.
- Added an optional PySide6 desktop dependency group.
- Updated the package version to 0.3.0.
- Added Windows setup instructions and explicit pytest asyncio configuration.

### Phase 3

- Enabled TLS certificate verification, configurable custom CA bundles, and explicit
  certificate-validation findings.
- Enforced strict host/URL parsing, wildcard matching, CIDR deny rules, private-address
  restrictions, and scoped redirects; built-in HTTP connections use validated IPs.
- Added OS credential-vault references and redaction for logs, finding/API responses,
  HTML/SARIF reports, CLI output, and optional AI triage input.
- Added local-client-only dashboard access with optional API bearer authentication.
- Corrected scan completion/failure/cancellation status handling.
- Added process-group management, timeout/cancellation cleanup, stderr reporting,
  missing-binary warnings, and shell-free scoped PoC execution.
- Restricted SQLite update fields/status values while retaining the existing schema.
- Added Phase 3 security regression tests and dashboard HTML escaping.
- Validation: 36 tests passed; dependency check, compilation, CLI help, and dashboard
  JavaScript syntax checks passed.

### MVP completion

- Added migration-safe scan lifecycle, timing, stage/task progress, persisted events,
  incremental findings/assets, and finding status lifecycle APIs.
- Added scan management endpoints for creation, status, cancellation, history,
  details, scope/assets, finding queries/updates, and live server-sent progress.
- Added real-data dashboard pages for overview, assessments, history, scope,
  vulnerabilities, reconnaissance, authentication profiles, reports, settings, and
  CLI help. Removed third-party font requests.
- Added a PySide6 native dashboard host, Windows setup script, and PyInstaller
  executable build script. The build explicitly bundles the dynamically imported API
  and relies on PyInstaller's Qt WebEngine hooks rather than collecting unused
  PySide6 modules.
- Fixed Windows setup shortcut creation and verified an isolated install, venv,
  desktop dependencies, and installed CLI launch.
- Added dashboard-accessible HTML/SARIF generation and metadata.
- Validation: 44 tests passed, including SQLite migration, scan API lifecycle, and
  embedded desktop-server tests. The packaged CLI help/serve commands and the
  packaged desktop's embedded API/dashboard returned successfully. A signed MSI and
  visual verification on a normal interactive desktop remain outstanding.

### URL-based assessment workflow

- Fixed the dashboard's New Assessment form and API to accept an authorized website
  URL directly while keeping existing scope-file API and CLI scans compatible.
- Validate absolute HTTP(S) URLs, require explicit authorization, validate private
  network CIDRs and resolved addresses, and carry the submitted scheme, port, and
  path into the existing scan pipeline.
- Store only the URL host and path as scan assets; query strings are not persisted
  with assets. IPv6 literals are normalized and formatted correctly.
- Verification: 8 focused API tests and 48 tests in the complete suite passed. The
  browser started a controlled loopback assessment through the real engine; all 11
  detection tasks completed, and HTML/SARIF report downloads returned successfully.

### Intrusive stage gating and dashboard refresh

- Made intrusive enablement assessment-specific: a server-wide
  `KESTREL_INTRUSIVE=true` cannot enable intrusive checks when the user leaves the
  form option unchecked. The environment setting is required only when an
  intrusive-capable stage is requested.
- Clarified that the red warning is informational, added a clear exploit-stage
  validation message, and formatted structured API validation errors by field.
- Bumped dashboard asset cache keys so browsers stop using stale JavaScript after
  UI changes.
- Verification: 10 focused API tests and 50 complete-suite tests passed. A browser
  assessment with intrusive tests unchecked completed recon, probe, ports, discover,
  and detect (11/11 tasks) against a controlled loopback site.

### Packaging, QA & Release Preparation

- Added three explicit assessment modes (`Basic Assessment`, `Authenticated Assessment`, `Controlled Security Research Lab`) and `GET /api/system/capabilities`.
- Added graphical Authentication Profile Management (`#authentication`, `/api/auth-profiles`) backed by the OS credential vault (`keyring://`).
- Added dedicated Assessment Results (`#results/<sid>`), Dependency Health (`#dependencies`), Technical Log Viewer (`/api/scans/{sid}/logs`), and PDF/JSON/CSV report exports alongside HTML and SARIF.
- Fixed notification overflow (max 3 visible, duplicate suppression, Clear All, Notification History), `ExposedArtifacts` soft-404 false positives, intrusive AuthZ gating, and TLS deprecation warnings in `TlsAudit._weak()`.
- Added `START_KESTREL.bat`, portable Windows packaging (`scripts/build_windows.ps1`), GitHub Actions CI (`.github/workflows/ci.yml`), `SECURITY.md`, `CONTRIBUTING.md`, `docs/`, and `FINAL_QA_REPORT.md`.

### Scanner dependency reporting and accurate outcomes

- Added per-tool executable/version/CLI compatibility preflight with explicit
  `KESTREL_<TOOL>_PATH` configuration and Windows installation guidance. ProjectDiscovery
  HTTPX is distinguished from the unrelated Python HTTPX CLI, and later PATH
  candidates are checked instead of trusting the first match.
- Added SQLMap Python-interpreter and Nikto Perl-script resolution, including clear
  missing-interpreter outcomes.
- Persisted migration-safe stage and scanner execution results. Assessment and stage
  states now distinguish `completed`, `partially_completed`, `failed`, `skipped`, and
  `unavailable_dependency`; failed adapters cannot make a stage appear completed.
- The dashboard now shows per-stage progress, adapter status/version/path, actual
  result counts, and missing/failure messages. FFUF matches are recorded as
  scope-validated discovered assets rather than vulnerability findings.
- Validation: 59 tests passed. The dashboard loaded in a browser and a real
  URL-based, non-intrusive assessment against the local Kestrel service completed:
  Nmap 7.95 executed, built-in detection checks ran, unavailable adapters were
  identified, and the assessment was correctly reported as partially completed.
- Environment limitation: Subfinder, Naabu, ProjectDiscovery HTTPX, Katana, FFUF,
  Nuclei, Nikto, SQLMap, Dalfox, and Interactsh were unavailable; the installed
  Python HTTPX executable was correctly rejected. Endpoint discovery from those
  adapters and external scanner detection could not be verified until their binaries
  are installed.
