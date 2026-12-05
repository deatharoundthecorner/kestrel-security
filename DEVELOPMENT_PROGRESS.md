# Kestrel Development Progress

## Current phase

MVP implementation complete; validation and packaging limitations recorded below.

## Completed

- Corrected the `aiolimiter` requirement from an unavailable `>=4.1` constraint to `>=1.1.1,<2`.
- Bumped the project and package version to `0.3.0`.
- Added `pytest-asyncio` to the development environment.
- Added an optional `desktop` dependency group for PySide6.
- Enabled verified TLS for built-in HTTP requests and added optional CA bundle support.
- Added scope-checked redirects, DNS address validation/pinning for built-in HTTP, and
  explicit private/reserved IP authorization through `allow_cidrs`.
- Added secure OS-vault credential references, log/report/API secret redaction, and
  local-only dashboard/API bearer-token protections.
- Corrected scan terminal statuses and failure persistence; hardened process timeout,
  cancellation, output handling, and shell-free PoC execution.
- Restricted SQLite update columns and statuses without changing the existing schema.
- Added dashboard output escaping and security-focused regression tests.
- Added additive SQLite scan lifecycle/progress/event/asset storage and legacy-status
  migration while preserving existing scan and finding records.
- Added a scan-management service and local API endpoints for starting, monitoring,
  cancelling, and listing scans, targets, findings, and on-demand HTML/SARIF reports.
- Connected the existing pipeline to persist stage/task progress, findings, and
  discovered assets as they arrive.
- Replaced the placeholder web view with database-backed overview, assessment,
  history, scope, vulnerability lifecycle, reconnaissance, authentication, report,
  settings/dependency, and CLI-help pages.
- Added a PySide6 desktop shell that starts and embeds the local dashboard, plus
  Windows setup and PyInstaller build scripts.
- Removed third-party font fetching; the dashboard now uses local system fonts.

## Validation

- Phase 2 baseline suite: 11 tests passed.
- Phase 3 full suite: 36 passed.
- Current complete suite: 50 passed (desktop embedded-server, API lifecycle,
  migration, findings, and prior security tests included).
- The browser loaded the live dashboard and displayed real empty-state values from
  the local database; page navigation, URL assessment form, settings, and API-backed
  scanner dependency values were checked. A controlled URL assessment was submitted
  in the browser and completed through the real scanner.
- Dashboard browser test loaded no third-party font resources.
- `python -m pip check`, Python compilation, CLI help, and `node --check ui/app.js`
  passed. The installed environment reports an unrelated invalid `~ip` distribution
  warning, but pip reports no broken requirements.
- `.\scripts\build_windows.ps1` completed and produced both executables.
- Packaged CLI `--help` and `serve` were verified; the packaged dashboard returned
  HTTP 200. The packaged desktop started its embedded API/dashboard, also returning
  HTTP 200.
- Source and packaged desktop server startup and shutdown paths were exercised.
- The Windows setup script was run against a disposable install/AppData directory;
  it created a venv, installed the desktop extra, created the Start Menu shortcut,
  and launched the installed CLI successfully.

## Remaining verification / limitations

- Native dashboard functionality was verified through its embedded server/API, but
  the desktop window was not visually inspected on a normal interactive display.
- A signed Windows installer/MSI and automatic updater are not included; setup uses
  a PowerShell script, and executable packaging uses PyInstaller.
- External scanner binaries independently resolve hostnames and may follow
  redirects internally; they are prevalidated but not internally DNS-pinned.
- The dashboard does not provide in-app editing of authentication profiles; those
  remain in the protected local scope file.

## Launch and build

- Web: `python -m kestrel serve` then visit `http://127.0.0.1:8080`.
- Desktop: install `python -m pip install -e ".[desktop]"`, then run
  `kestrel-desktop`.
- Windows setup: `.\scripts\setup_windows.ps1`.
- Windows PyInstaller packaging: `.\scripts\build_windows.ps1`.

## URL workflow correction

- Reproduced the reported issue: the service and dashboard were healthy at
  `127.0.0.1:8080`, but the New Assessment page required a scope YAML path and
  `POST /api/scans` rejected a URL-only request with HTTP 422. Port `18765` was
  not serving Kestrel; the documented launch port is `8080`.
- Added direct absolute HTTP(S) target URL input with an authorization checkbox,
  optional explicit private-network CIDRs, and safe default stages. The form now
  connects to the existing scan API and pipeline; it does not require target files.
- The API keeps legacy scope-file requests for CLI/backward compatibility. Direct
  URL scans validate URL syntax, authorization, scope, DNS addresses, and private
  address rules before queuing. The existing pipeline receives the original
  scheme, port, and path.
- Verification: 8 focused URL/API tests and all 48 project tests passed. The desktop
  embedded-server startup test passed. The browser submitted `http://127.0.0.1`
  with explicit loopback authorization; the real detection stage completed 11/11
  tasks, recorded its target and progress, and returned HTML (200) and SARIF (2.1.0).
- The browser had cached `/static/app.js?v=0.3.0` while the source changed without
  a cache-key change. The server returned the current script, but the cached page
  rendered the prior scope-file form. Incremented the stylesheet and script cache
  keys; reloading the same `127.0.0.1:8080` dashboard displayed the URL form.

## Intrusive-disabled assessment correction

- The intrusive checkbox is false by default and the default stage list excludes
  exploit. Confirmed the warning is presentational; it does not disable submission.
- Made the API runner use a per-scan settings copy so a server-wide
  `KESTREL_INTRUSIVE=true` cannot run intrusive checks for a user who left them
  disabled. The environment opt-in is required only for a requested intrusive
  stage. Explicit exploit selection still requires the checkbox, authorization,
  and environment opt-in.
- Improved dashboard feedback for structured API validation errors and explicitly
  explains that leaving intrusive tests off still permits all five normal stages.
- Browser verification: submitted the default recon/probe/ports/discover/detect
  stages with intrusive unchecked against a controlled loopback HTTP site. The real
  scan completed 11/11 tasks, recorded 5 actual findings, and reported
  `Intrusive: no`. Invalid CIDR input displayed a field-specific API error; selecting
  exploit with intrusive unchecked displayed a clear error without enabling it.
- Restarted the existing service from the project directory after confirming no
  active scan remained. The dashboard returned HTTP 200 afterward, and the completed
  controlled scan remained in history.
- Validation: 10 focused API tests, 50 full-suite tests, Python compilation,
  dashboard JavaScript syntax, CLI help, and `pip check` passed.

## Scanner dependency reporting and accurate outcomes

- Added version/help preflight for each external adapter, explicit per-tool
  executable paths, Windows installation guidance, and detection of the Python
  HTTPX versus ProjectDiscovery HTTPX PATH collision.
- Added interpreter resolution for SQLMap scripts and Perl resolution for Nikto.
- Persisted stage/adapter outcomes in additive SQLite columns and API responses.
  Stages and scans no longer report `completed` when required scanner adapters are
  unavailable or fail; failures and unavailable dependencies include recorded
  messages.
- Updated the dashboard's Settings and Scan History pages to show compatible,
  missing, incompatible, failed, and executed adapters, versions, paths, errors,
  actual result counts, and stage outcomes.
- FFUF results now produce scoped endpoint assets from actual matches instead of
  incorrectly classifying every match as a vulnerability finding.
- Dependency inventory on this machine: Nmap 7.95 is compatible; the `httpx.exe`
  on PATH is the Python HTTPX CLI and was rejected; Subfinder, Naabu, Katana, FFUF,
  Nuclei, Nikto, SQLMap, Dalfox, and Interactsh are missing.
- Browser verification: dashboard and dependency settings loaded. A real, local
  URL assessment ran all five normal stages with intrusive testing disabled.
  Nmap and built-in checks executed; unavailable tools were reported, and the
  assessment ended `partially_completed` with real findings rather than a false
  success. This controlled localhost validation did not substitute for external
  endpoint-discovery or external detection tool verification.
- Validation: 59 tests passed; Python compilation, dashboard JavaScript syntax,
  CLI help, and `pip check` passed. `pip check` reported no broken requirements;
  the environment emits an unrelated invalid `~ip` distribution warning.
