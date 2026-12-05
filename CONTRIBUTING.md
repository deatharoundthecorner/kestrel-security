# Contributing to KESTREL

Thank you for contributing to KESTREL.

## Development Setup

On Windows PowerShell:

```powershell
cd kestrel
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

## Verification Checks

Run all checks before submitting changes:

```powershell
python -m pip check
python -m compileall -q kestrel tests
node --check ui/app.js
python -m pytest -p no:cacheprovider -q
```

## Coding & Security Guidelines

- Preserve existing architecture and backward compatibility.
- Never disable TLS verification (`verify=False`) as a workaround.
- Never hardcode credentials or expose secrets in logs, API responses, or reports.
- Never weaken scope validation, SSRF protection, or intrusive-mode gating.
- Add regression tests in `tests/` for all bug fixes and new features using local synthetic fixtures (never contact external targets in automated tests).
