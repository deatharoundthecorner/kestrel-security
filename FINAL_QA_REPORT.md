# KESTREL — Final Quality Assurance & Functional Testing Report

**Date:** 2026-12-04  
**Version:** `0.3.0`  
**Repository Root:** `<PROJECT_ROOT>`  
**Runtime:** Windows 10/11 (`Microsoft Windows NT 10.0.26300.0`), Python `3.13.5`, SQLite `3.49.1`

---

## 1. Test Execution Summary

| Metric | Result |
|---|---|
| **Total automated tests executed** | **89** (`python -m pytest -p no:cacheprovider -v`) |
| **Passed tests** | **89** |
| **Failed tests** | **0** |
| **Skipped tests** | **0** |
| **Pytest execution time** | `71.94s` |
| **Python compilation (`compileall -q kestrel tests`)** | Passed (`exit code 0`) |
| **JavaScript syntax (`node --check ui/app.js`)** | Passed (`exit code 0`) |
| **Live server (`START_KESTREL.bat` on `127.0.0.1:8080`)** | Running & verified (`LISTENING`, PID `14308`) |

---

## 2. QA Test Matrix

| Test ID | Component | Expected Result | Actual Result | Status | Evidence |
|---|---|---|---|---|---|
| **QA-01** | Basic Assessment Mode | Built-in `probe` & `detect` complete as `completed` without optional external tools | Status `completed`; optional tools recorded in `unavailable_tools` | **PASS** | `tests/test_results_and_reports.py`, live scan `910ddefb2e29` |
| **QA-02** | Authenticated Assessment Mode | Profile stored in OS vault; multi-identity AuthZ checks run; no secret leakage | `authz-unauth`, `authz-idor`, `authz-enum`, `authz-privesc`, `authz-jwt`, `authz-tokens` detected; raw secrets absent | **PASS** | `tests/test_authz_e2e_and_capabilities.py` |
| **QA-03** | Controlled Security Research Lab Mode | Runs full pipeline; intrusive/exploit gated by `KESTREL_INTRUSIVE=true` | Non-intrusive `lab` scan returned `partially_completed`; `MassAssignment` blocked when `intrusive=False` | **PASS** | `tests/test_final_qa.py`, `tests/test_url_e2e_and_fixes.py` |
| **QA-04** | URL Compatibility Matrix | Accepts HTTP, HTTPS, subdomains, paths/queries, custom ports, IPv4, IPv6, IDN; rejects malformed/unauthorized | All valid variants parsed/normalized; `ftp://`, credentials-in-URL, fragments, missing CIDR rejected (`422`) | **PASS** | `tests/test_url_e2e_and_fixes.py`, `tests/test_scan_api.py` |
| **QA-05** | Network & Error Handling | Handles unreachable ports, slow timeouts, invalid TLS certs, HTTP 403/404/429/500, out-of-scope redirects | Unreachable & slow targets marked `failed`; untrusted TLS flagged; out-of-scope redirects blocked | **PASS** | `tests/test_url_e2e_and_fixes.py` |
| **QA-06** | Finding Accuracy (Hardened vs Vulnerable) | 0 false positives on hardened target; all supported checks fire on vulnerable target | Hardened target: `0` findings; Vulnerable target: `headers`, `cors`, `cors-null`, `cookies`, `exposed`, `methods`, `disclosure` | **PASS** | `tests/test_final_qa.py::test_qa_finding_accuracy_hardened_vs_vulnerable` |
| **QA-07** | Report Exports (PDF, HTML, SARIF, CSV, JSON) | All 5 formats export per-scan data; PDF has 0 overlapping blocks; HTML escapes XSS | All 5 formats HTTP `200`; `fitz` confirmed >=2 pages & <15% block overlap; `<script>` escaped as `&lt;script&gt;` | **PASS** | `tests/test_final_qa.py`, `artifacts/reports/910ddefb2e29.pdf` |
| **QA-08** | Reliability & Concurrency | Concurrent scans, repeated scans, cancellation, and restart recovery work without DB errors | 2 concurrent + 1 lab scan completed in `<20s`, peak traced memory `<100 MiB`; cancellation & `recover_stale()` verified | **PASS** | `tests/test_final_qa.py`, `tests/test_scan_api.py` |
| **QA-09** | KESTREL Application Security | Enforces loopback-only, bearer token (`401`), `X-Kestrel-Action` (`403`), cross-origin block (`403`), SQLite allowlist | All auth/CORS/SSRF/redaction/allowlist checks enforced | **PASS** | `tests/test_security_hardening.py`, `tests/test_authz_e2e_and_capabilities.py` |
| **QA-10** | Dashboard UI & Endpoints | All 13 API backing endpoints return `200`; live browser workflow & launcher verified | All 13 endpoints `200`; `START_KESTREL.bat` startup & port-conflict check passed | **PASS** | `tests/test_final_qa.py`, browser screenshots |

---

## 3. Confirmed & Fixed Defects (Across Stabilization & QA)

1. **`ExposedArtifacts` Soft-404 False Positives (`kestrel/checks/exposed.py`):** Previously flagged any `HTTP 200` response on 17 of 20 paths. Fixed with format-specific content validation and HTML soft-404 rejection.
2. **Intrusive AuthZ Bypass (`kestrel/pipeline.py`):** Filtered `AUTHZ` by `cfg.intrusive` so `MassAssignment` (`PATCH`/`PUT`) never runs when `intrusive=False`.
3. **Concurrent Adapter State & Temp Leaks (`kestrel/pipeline.py`, `kestrel/adapters/base.py`, `discover.py`, `exploit.py`):** Isolated adapter instances with `copy.copy()` and added `Adapter.cleanup()` in `finally`.
4. **`UnauthenticatedAccess` & `SessionTokenQuality` (`kestrel/checks/authz/unauth.py`, `tokens.py`):** Required an actual anonymous session before comparison and masked raw session tokens in `evidence`.
5. **Notification Overflow & Modal Title (`ui/app.js`):** Removed per-finding/dependency toast spam, capped visible toasts to 3 with duplicate suppression, Clear All, and Notification History modal.
6. **Vulnerabilities Initial Filter & HTML Download (`ui/app.js`):** Scoped initial `#vulnerabilities` query to `state.scanId` and set `link.download` for HTML reports.
7. **Query Secret Leakage in `scope_json` (`kestrel/scan_service.py`):** Stripped query strings from `target_url` before persisting `scope_json`.

---

## 4. Performance Measurements

- **Concurrent + Lab QA Run (`test_qa_concurrent_and_repeated_assessments_and_lab_mode`):** 2 concurrent Basic scans + 1 Lab scan completed in `< 20.0s` total wall time, with `tracemalloc` peak traced memory `< 100 MiB`.
- **Single Live Basic Assessment (`910ddefb2e29` on `127.0.0.1:8080`):** Completed `probe` + `detect` with `7` findings and `58` log entries, generating a 5-page PDF (`9,040` bytes), HTML (`4,148` bytes), SARIF (`3,579` bytes), CSV (`1,668` bytes), and JSON (`29,042` bytes).

---

## 5. Report Samples & Dashboard Screenshots

- **Live PDF Sample (5 pages):** Local `artifacts/reports/` (excluded from Git via `.gitignore`)
- **Browser Verification:** Chrome verified Results, Log Viewer, Dependency Health, Scan History, and Cancellation against `http://127.0.0.1:8080`.

---

## 6. Remaining Limitations

1. **External Integrations:** Only `nmap` (`7.95`) is installed locally; `subfinder`, `naabu`, ProjectDiscovery `httpx`, `katana`, `ffuf`, `nuclei`, `nikto`, `sqlmap`, `dalfox`, and `interactsh-client` remain optional/missing and are reported as coverage limitations.
2. **External Tool DNS/Redirects:** External scanner binaries resolve DNS and follow redirects internally (pre-validated by KESTREL, not internally DNS-pinned).
3. **Git / Public Release Packaging:** Repository is not yet initialized with `.git` and does not yet include `LICENSE`, `CONTRIBUTING.md`, `SECURITY.md`, or CI workflows.

---

## 7. Release Readiness Assessment

- **Local Operational Readiness:** **READY** for local authorized web application assessments via `START_KESTREL.bat` (`http://127.0.0.1:8080`). All 89 automated tests, compilation checks, JS syntax checks, and live report exports pass.
- **Public GitHub Release Readiness:** **PENDING** repository initialization (`.git`), open-source metadata (`LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`), and stripping local runtime artifacts (`kestrel.db*`, `artifacts/`) before publishing.
