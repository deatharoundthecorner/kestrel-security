# Third-Party Notices and License Compliance

KESTREL itself is licensed under the **MIT License** (see `LICENSE`).
The portable Windows distribution and source builds incorporate or interact with the following third-party open-source components:

## 1. LGPLv3 Components (Dynamic Linking in Portable Distribution)

- **PySide6 / shiboken6 / Qt for Python** (`6.12.1`) — Licensed under **LGPL-3.0-only** (or GPL-2.0/GPL-3.0).
  - In `Kestrel-Portable` (PyInstaller `--onedir` distribution), Qt and PySide6 shared libraries reside in `_internal\PySide6\` and `_internal\shiboken6\` and are dynamically linked.
  - Users may modify or replace those dynamically linked LGPLv3 shared libraries with compatible versions.
  - Official Qt / PySide6 source and license information: <https://www.qt.io/licensing/> and <https://pypi.org/project/PySide6/>.

## 2. Build Tooling Exception

- **PyInstaller** (`6.22.3`) — Licensed under **GPL-2.0-or-later with the PyInstaller Bootloader Exception**, which explicitly permits distributing non-GPL/MIT applications packaged with the PyInstaller bootloader.

## 3. Weak Copyleft Components

- **certifi** (`2026.11.20`) — Licensed under **MPL-2.0**.

## 4. Permissive Runtime Dependencies (MIT / BSD / Apache-2.0 / PSF / ISC)

- **FastAPI** (MIT), **Starlette** (BSD-3-Clause), **Uvicorn** (BSD-3-Clause), **Typer** (MIT), **Rich** (MIT), **HTTPX** (BSD-3-Clause), **httpcore** (BSD-3-Clause), **Pydantic** (MIT), **pydantic-settings** (MIT), **Jinja2** (BSD-3-Clause), **MarkupSafe** (BSD-3-Clause), **PyYAML** (MIT), **aiolimiter** (MIT), **keyring** (MIT), **python-dotenv** (BSD-3-Clause), **ReportLab** (BSD-3-Clause), **cryptography** (Apache-2.0 OR BSD-3-Clause), **anyio** (MIT), **h11** (MIT), **click** (BSD-3-Clause), **shellingham** (ISC).

## 5. Development / Test-Only Dependencies (Not Distributed in Portable Binaries)

- **PyMuPDF** (`2.2`, AGPL-3.0 / Commercial) is listed only under `[project.optional-dependencies].dev` for local PDF layout verification in `tests/test_final_qa.py`. It is **not** imported by KESTREL runtime code and is **not** bundled in `Kestrel-Portable` or `kestrel-cli`.
- **pytest** (MIT), **pytest-asyncio** (Apache-2.0), **trustme** (MIT OR Apache-2.0), **pypdf** (BSD-3-Clause).
