from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path


@dataclass(frozen=True)
class ScannerSpec:
    name: str
    executable: str
    stage: str | None
    supported_major: int
    recommended_version: str
    version_args: tuple[str, ...]
    help_args: tuple[str, ...]
    required_flags: tuple[str, ...]
    windows_install: str
    release_url: str
    intrusive: bool = False
    optional: bool = False


SCANNER_SPECS = (
    ScannerSpec(
        "subfinder", "subfinder", "recon", 2, "v2.17.0",
        ("-version",), ("-h",), ("-d", "-silent", "-json"),
        "go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.17.0",
        "https://github.com/projectdiscovery/subfinder/releases",
    ),
    ScannerSpec(
        "naabu", "naabu", "ports", 2, "v2.7.0",
        ("-version",), ("-h",), ("-host", "-json", "-silent", "-top-ports"),
        "go install github.com/projectdiscovery/naabu/v2/cmd/naabu@v2.7.0",
        "https://github.com/projectdiscovery/naabu/releases",
    ),
    ScannerSpec(
        "nmap", "nmap", "ports", 7, "7.x",
        ("--version",), ("-h",), ("-sV", "-Pn", "--top-ports", "-oX"),
        "winget install --id Insecure.Nmap -e",
        "https://nmap.org/download.html",
    ),
    ScannerSpec(
        "httpx", "httpx", "probe", 1, "v1.12.0",
        ("-version",), ("-h",), ("-u", "-json", "-silent", "-td", "-timeout"),
        "go install github.com/projectdiscovery/httpx/cmd/httpx@v1.12.0",
        "https://github.com/projectdiscovery/httpx/releases",
    ),
    ScannerSpec(
        "katana", "katana", "discover", 1, "v1.8.0",
        ("-version",), ("-h",), ("-u", "-jsonl", "-silent", "-d", "-jc"),
        "go install github.com/projectdiscovery/katana/cmd/katana@v1.8.0",
        "https://github.com/projectdiscovery/katana/releases",
    ),
    ScannerSpec(
        "ffuf", "ffuf", "discover", 2, "v2.3.0",
        ("-V",), ("-h",), ("-u", "-w", "-mc", "-of", "-o", "-s"),
        "go install github.com/ffuf/ffuf/v2@v2.3.0",
        "https://github.com/ffuf/ffuf/releases",
    ),
    ScannerSpec(
        "nuclei", "nuclei", "detect", 3, "v3.11.1",
        ("-version",), ("-h",),
        ("-u", "-jsonl", "-silent", "-severity", "-timeout"),
        "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@v3.11.1",
        "https://github.com/projectdiscovery/nuclei/releases",
    ),
    ScannerSpec(
        "nikto", "nikto", "detect", 2, "v2.6.1",
        ("-Version",), ("-Help",),
        ("-h", "-Format", "-nointeractive", "-maxtime", "-Display"),
        "Install Strawberry Perl and Nikto; set KESTREL_NIKTO_PATH to nikto.pl "
        "and KESTREL_PERL_PATH to perl.exe.",
        "https://github.com/sullo/nikto/releases",
    ),
    ScannerSpec(
        "sqlmap", "sqlmap", "exploit", 1, "1.10",
        ("--version",), ("-hh",),
        ("-u", "--batch", "--smart", "--level", "--risk", "--parse-errors", "--output-dir"),
        "Install Python, download the official release, and set KESTREL_SQLMAP_PATH "
        "to sqlmap.py.",
        "https://github.com/sqlmapproject/sqlmap/releases",
        intrusive=True,
    ),
    ScannerSpec(
        "dalfox", "dalfox", "exploit", 3, "v3.3.0",
        ("version",), ("--help",), ("--format", "--silence"),
        "Download the Windows executable from the official GitHub release.",
        "https://github.com/hahwul/dalfox/releases",
        intrusive=True,
    ),
    ScannerSpec(
        "interactsh", "interactsh-client", None, 1, "v1.4.1",
        ("-version",), ("-h",), ("-json", "-server"),
        "go install github.com/projectdiscovery/interactsh/cmd/interactsh-client@v1.4.1",
        "https://github.com/projectdiscovery/interactsh/releases",
        optional=True,
    ),
)

_SPEC_BY_NAME = {spec.name: spec for spec in SCANNER_SPECS}
_VERSION_RE = re.compile(r"(?<!\d)v?(\d+)\.(\d+)(?:\.(\d+))?", re.IGNORECASE)
_PROBE_TIMEOUT_SECONDS = 5


@dataclass(frozen=True)
class DependencyResult:
    name: str
    stage: str | None
    command: tuple[str, ...]
    status: str
    version: str | None
    path: str | None
    message: str | None
    recommended_version: str
    windows_install: str
    release_url: str
    optional: bool
    enabled: bool = True
    checked_at: str = ""

    @property
    def available(self) -> bool:
        return self.status == "available"

    def as_dict(self) -> dict:
        return {
            "name": self.name,
            "stage": self.stage,
            "command": self.command[0] if self.command else None,
            "status": self.status,
            "installed": self.available,
            "available": self.available,
            "compatible": self.status == "available",
            "enabled": self.enabled,
            "version": self.version,
            "path": self.path,
            "message": self.message,
            "recommended_version": self.recommended_version,
            "windows_install": self.windows_install,
            "release_url": self.release_url,
            "optional": self.optional,
            "checked_at": self.checked_at,
        }


def _result(
    spec: ScannerSpec,
    status: str,
    *,
    command: tuple[str, ...] = (),
    version: str | None = None,
    path: str | None = None,
    message: str | None = None,
    enabled: bool = True,
) -> DependencyResult:
    return DependencyResult(
        spec.name, spec.stage, command, status, version, path, message,
        spec.recommended_version, spec.windows_install, spec.release_url,
        spec.optional, enabled, datetime.now(timezone.utc).isoformat(timespec="seconds"),
    )


def _path_candidates(executable: str) -> list[str]:
    candidates = []
    seen = set()
    for directory in os.environ.get("PATH", "").split(os.pathsep):
        if not directory:
            continue
        path = shutil.which(executable, path=directory)
        if path:
            normalized = os.path.normcase(os.path.abspath(path))
            if normalized not in seen:
                seen.add(normalized)
                candidates.append(os.path.abspath(path))
    return candidates


def _run_probe(command: tuple[str, ...], args: tuple[str, ...]) -> tuple[int, str]:
    options = {
        "capture_output": True,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "stdin": subprocess.DEVNULL,
        "timeout": _PROBE_TIMEOUT_SECONDS,
        "shell": False,
    }
    if os.name == "nt":
        options["creationflags"] = subprocess.CREATE_NO_WINDOW
    try:
        completed = subprocess.run([*command, *args], **options)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"version/help probe failed: {exc}") from exc
    output = f"{completed.stdout}\n{completed.stderr}"[:65536]
    return completed.returncode, output


def _check_candidate(
    spec: ScannerSpec, command: tuple[str, ...], cfg
) -> DependencyResult:
    path = " ".join(command)
    try:
        version_code, version_output = _run_probe(command, spec.version_args)
    except RuntimeError as exc:
        return _result(
            spec, "incompatible", command=command, path=path, message=str(exc),
        )
    match = _VERSION_RE.search(version_output)
    if version_code != 0 or not match:
        message = "Could not read a compatible scanner version."
        if spec.name == "httpx":
            message = (
                "Not a compatible ProjectDiscovery HTTPX executable; install "
                "ProjectDiscovery HTTPX and set KESTREL_HTTPX_PATH if needed."
            )
        return _result(
            spec, "incompatible", command=command, path=path,
            message=message,
        )
    version = ".".join(part for part in match.groups() if part is not None)
    major = int(match.group(1))
    if major != spec.supported_major:
        return _result(
            spec, "incompatible", command=command, version=version, path=path,
            message=f"Expected {spec.name} major version {spec.supported_major}; found {version}.",
        )
    try:
        help_code, help_output = _run_probe(command, spec.help_args)
    except RuntimeError as exc:
        return _result(
            spec, "incompatible", command=command, version=version, path=path,
            message=str(exc),
        )
    lowered = help_output.casefold()
    required_flags = spec.required_flags
    if spec.name == "nuclei" and cfg.intrusive:
        required_flags += ("-dast", "-fuzz")
    missing = [flag for flag in required_flags if flag.casefold() not in lowered]
    if help_code != 0 or missing:
        reason = "Required CLI options not found: " + ", ".join(missing) if missing else (
            "The scanner help command failed."
        )
        return _result(
            spec, "incompatible", command=command, version=version, path=path,
            message=reason,
        )
    return _result(
        spec, "available", command=command, version=version, path=path,
        message=None,
    )


def _candidate_commands(spec: ScannerSpec, cfg) -> tuple[list[tuple[str, ...]], bool]:
    explicit = getattr(cfg, f"{spec.name}_path", None)
    if explicit:
        path = Path(explicit).expanduser()
        if not path.is_file():
            return [], True
        path = path.resolve()
        if spec.name == "nikto" and path.suffix.casefold() == ".pl":
            perl = getattr(cfg, "perl_path", None)
            if perl:
                perl_path = Path(perl).expanduser()
                perl_candidates = [str(perl_path.resolve())] if perl_path.is_file() else []
            else:
                perl_candidates = _path_candidates("perl")
            return [(candidate, str(path)) for candidate in perl_candidates], True
        if spec.name == "sqlmap" and path.suffix.casefold() == ".py":
            interpreter = getattr(cfg, "sqlmap_python_path", None)
            if interpreter:
                python_path = Path(interpreter).expanduser()
                candidates = [str(python_path.resolve())] if python_path.is_file() else []
            elif getattr(sys, "frozen", False):
                candidates = _path_candidates("python")
            else:
                candidates = [sys.executable]
            return [(candidate, str(path)) for candidate in candidates], True
        return [(str(path),)], True

    if spec.name == "nikto":
        direct = [(path,) for path in _path_candidates("nikto")]
        scripts = _path_candidates("nikto.pl")
        perl = getattr(cfg, "perl_path", None)
        if perl:
            perl_path = Path(perl).expanduser()
            perl_candidates = [str(perl_path.resolve())] if perl_path.is_file() else []
        else:
            perl_candidates = _path_candidates("perl")
        if scripts and perl_candidates:
            direct.extend((interpreter, script) for script in scripts for interpreter in perl_candidates)
        return direct, False
    return [(path,) for path in _path_candidates(spec.executable)], False


def inspect_tool(name: str, cfg) -> DependencyResult:
    try:
        spec = _SPEC_BY_NAME[name]
    except KeyError as exc:
        raise ValueError(f"unknown scanner dependency: {name}") from exc
    candidates, explicit = _candidate_commands(spec, cfg)
    enabled = bool(getattr(cfg, "allow_external_scanners", False)) and (
        not spec.intrusive or bool(cfg.intrusive)
    )
    if not candidates:
        configured = getattr(cfg, f"{spec.name}_path", None)
        if spec.name == "nikto" and configured and Path(configured).suffix.casefold() == ".pl":
            if Path(configured).is_file():
                message = (
                    "Nikto script is configured but Perl was not found; set KESTREL_PERL_PATH."
                )
            else:
                message = "Configured Nikto script does not exist."
        elif (
            spec.name == "sqlmap" and configured
            and Path(configured).suffix.casefold() == ".py" and Path(configured).is_file()
        ):
            message = (
                "SQLMap's Python script is configured but no interpreter was found; "
                "set KESTREL_SQLMAP_PYTHON_PATH."
            )
        else:
            message = (
                f"Configured path for {spec.name} does not exist."
                if explicit
                else f"{spec.executable} was not found on PATH."
            )
        return _result(spec, "missing", message=message, enabled=enabled)
    failures = []
    for command in candidates:
        result = _check_candidate(spec, command, cfg)
        if result.available:
            return DependencyResult(
                result.name, result.stage, result.command, result.status,
                result.version, result.path, result.message,
                result.recommended_version, result.windows_install,
                result.release_url, result.optional, enabled, result.checked_at,
            )
        failures.append(result)
        if explicit:
            break
    last = failures[-1]
    return DependencyResult(
        last.name, last.stage, last.command, last.status,
        last.version, last.path, last.message,
        last.recommended_version, last.windows_install,
        last.release_url, last.optional, enabled, last.checked_at,
    )


def inspect_tools(names: list[str] | tuple[str, ...], cfg) -> dict[str, DependencyResult]:
    unique_names = list(dict.fromkeys(names))
    if not unique_names:
        return {}
    with ThreadPoolExecutor(max_workers=min(4, len(unique_names))) as executor:
        results = list(executor.map(lambda name: inspect_tool(name, cfg), unique_names))
    return {result.name: result for result in results}


def required_scanner_names(stages: list[str], intrusive: bool, cfg) -> list[str]:
    names = [
        spec.name for spec in SCANNER_SPECS
        if spec.stage in stages and (not spec.intrusive or intrusive)
    ]
    if cfg.interactsh_server and not cfg.dry_run:
        names.append("interactsh")
    return names


def scanner_specs() -> tuple[ScannerSpec, ...]:
    return SCANNER_SPECS
