# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `0.3.x` | Yes |
| `< 0.3.0` | No |

## Reporting a Vulnerability

If you discover a security vulnerability in KESTREL itself (such as SSRF bypass, scope enforcement bypass, dashboard authentication bypass, credential leakage, or report XSS):

1. Do **not** open a public GitHub issue with exploit details.
2. Report privately to the repository maintainers with reproduction steps, affected component, and impact assessment.
3. Allow reasonable time for remediation and regression testing before public disclosure.

## Security Design Principles

- **Explicit Authorization:** URL and scope-file assessments require explicit scope definition. Loopback, private, link-local, and reserved IP destinations are rejected unless explicitly covered by `allow_cidrs`.
- **SSRF & Redirect Protection:** KESTREL's built-in `ScopedClient` pins resolved IP addresses at the network backend while preserving TLS SNI, and revalidates every redirect destination against `Scope`.
- **TLS Verification:** Certificate verification is enabled by default (`KESTREL_CA_BUNDLE` supports private assessment PKI). KESTREL never disables TLS verification to make a scan pass.
- **Credential Vault Isolation:** Authentication profile secrets are stored in the OS credential vault (`keyring://` references) and are never persisted in SQLite, browser storage, logs, or reports.
- **Local-Only Dashboard:** The web dashboard binds to `127.0.0.1` by default, rejects non-loopback clients, requires `X-Kestrel-Action: confirm` and `application/json` on mutating endpoints, blocks cross-origin writes, and supports optional `KESTREL_DASHBOARD_TOKEN` bearer authentication.
- **Intrusive Gating:** Intrusive checks and exploit adapters (`sqlmap`, `dalfox`, `Nuclei -dast/-fuzz`, `MassAssignment`) are disabled by default and require `KESTREL_INTRUSIVE=true` plus explicit per-scan confirmation.

## Responsible Use

KESTREL is intended exclusively for **authorized security assessments** of systems you own or have explicit written permission to test.
