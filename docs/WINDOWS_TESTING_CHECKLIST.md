# Independent Windows Portable Verification Checklist

Use this checklist to verify `Kestrel-0.3.0-win64-portable.zip` on a **separate Windows 10/11 computer without Python installed**.

## 1. Prerequisites & Extraction

- [ ] Confirm Python is **not** installed or not on `PATH` on the test machine.
- [ ] Verify the ZIP checksum against `SHA256SUMS.txt`:
  ```powershell
  Get-FileHash .\Kestrel-0.3.0-win64-portable.zip -Algorithm SHA256
  ```
- [ ] Extract `Kestrel-0.3.0-win64-portable.zip` to a standard user folder (no administrator privileges required).

## 2. Application Startup & Dashboard Rendering

- [ ] Launch `Kestrel-Portable\Kestrel-Portable.exe`.
- [ ] Note whether Windows SmartScreen displays an "Unknown publisher" prompt (expected while unsigned).
- [ ] Confirm the desktop window opens and renders the KESTREL **Overview** dashboard without error dialogs.
- [ ] Verify navigation across **New assessment**, **Scan history**, **Dependency health**, and **Reports**.

## 3. Controlled Local Assessment & Results

- [ ] Start a controlled local HTTP test server (or target an authorized local loopback app).
- [ ] On **New assessment**, keep **Basic Assessment** selected, enter the local URL and `127.0.0.1/32` in **Authorized private IP ranges**, check the authorization box, and click **Start authorized assessment**.
- [ ] Confirm the assessment completes with status `completed` (not `partially_completed`) and shows **View Results**.
- [ ] Open **Assessment results** and verify:
  - Executive summary, 6-card severity summary, target info, findings table, network services, coverage, and sanitized technical logs render properly.
- [ ] Verify **Dependency health** shows external tools cleanly separated from security findings.

## 4. Report Exports, Persistence & Shutdown

- [ ] Download all 5 report formats (`PDF`, `HTML`, `SARIF`, `CSV`, `JSON`) and verify the PDF opens cleanly.
- [ ] Close the KESTREL desktop window (`X` button) and confirm the `Kestrel-Portable.exe` process exits cleanly in Task Manager.
- [ ] Relaunch `Kestrel-Portable.exe` and verify the completed assessment remains in **Scan history** (`%LOCALAPPDATA%\Kestrel\kestrel.db`).
