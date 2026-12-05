import json
from types import SimpleNamespace

from kestrel import dependencies
from kestrel.adapters.discover import Ffuf
from kestrel.config import Settings
from kestrel.models import Target
from kestrel.pipeline import _aggregate_status
from kestrel.scope import Scope


def _scanner_path(tmp_path, name="httpx.exe"):
    path = tmp_path / name
    path.write_text("test executable placeholder", encoding="utf-8")
    return path


def test_dependency_preflight_accepts_projectdiscovery_httpx_and_rejects_python_httpx(
    tmp_path, monkeypatch
):
    executable = _scanner_path(tmp_path)
    cfg = Settings(_env_file=None, httpx_path=executable)

    def compatible_probe(_command, args):
        if args == ("-version",):
            return 0, "httpx version v1.12.0"
        return 0, "Options: -u -json -silent -td -timeout"

    monkeypatch.setattr(dependencies, "_run_probe", compatible_probe)
    result = dependencies.inspect_tool("httpx", cfg)
    assert result.status == "available"
    assert result.version == "1.12.0"
    assert result.command == (str(executable.resolve()),)

    def python_httpx_probe(_command, args):
        if args == ("-version",):
            return 0, "httpx 0.28.1"
        raise AssertionError("incompatible version must be rejected before help probing")

    monkeypatch.setattr(dependencies, "_run_probe", python_httpx_probe)
    result = dependencies.inspect_tool("httpx", cfg)
    assert result.status == "incompatible"
    assert result.version == "0.28.1"
    assert "Expected httpx major version 1" in result.message


def test_dependency_preflight_tries_later_path_candidate(tmp_path, monkeypatch):
    first = _scanner_path(tmp_path, "python-httpx.exe")
    second = _scanner_path(tmp_path, "projectdiscovery-httpx.exe")
    monkeypatch.setattr(
        dependencies, "_path_candidates", lambda _executable: [str(first), str(second)]
    )
    cfg = Settings(_env_file=None)

    def probe(command, args):
        if args == ("-version",):
            return 0, "httpx 0.28.1" if command[0] == str(first) else "httpx v1.12.0"
        return 0, "Options: -u -json -silent -td -timeout"

    monkeypatch.setattr(dependencies, "_run_probe", probe)
    result = dependencies.inspect_tool("httpx", cfg)
    assert result.status == "available"
    assert result.command == (str(second),)


def test_dependency_preflight_reports_missing_explicit_binary(tmp_path):
    cfg = Settings(_env_file=None, httpx_path=tmp_path / "missing-httpx.exe")
    result = dependencies.inspect_tool("httpx", cfg)
    assert result.status == "missing"
    assert result.as_dict()["recommended_version"] == "v1.12.0"
    assert result.as_dict()["windows_install"]


def test_dependency_preflight_uses_explicit_python_for_sqlmap_script(tmp_path, monkeypatch):
    script = _scanner_path(tmp_path, "sqlmap.py")
    interpreter = _scanner_path(tmp_path, "python.exe")
    cfg = Settings(
        _env_file=None, sqlmap_path=script, sqlmap_python_path=interpreter,
    )

    def probe(command, args):
        assert command == (str(interpreter.resolve()), str(script.resolve()))
        if args == ("--version",):
            return 0, "1.10.0"
        return 0, "-u --batch --smart --level --risk --parse-errors --output-dir"

    monkeypatch.setattr(dependencies, "_run_probe", probe)
    result = dependencies.inspect_tool("sqlmap", cfg)
    assert result.status == "available"
    assert result.version == "1.10.0"


def test_dependency_preflight_requires_perl_for_configured_nikto_script(tmp_path):
    script = _scanner_path(tmp_path, "nikto.pl")
    cfg = Settings(_env_file=None, nikto_path=script, perl_path=tmp_path / "missing-perl.exe")
    result = dependencies.inspect_tool("nikto", cfg)
    assert result.status == "missing"
    assert "KESTREL_PERL_PATH" in result.message


def test_ffuf_results_are_scoped_discovered_assets_not_vulnerability_findings(tmp_path):
    output = tmp_path / "ffuf.json"
    output.write_text(json.dumps({
        "results": [
            {"url": "https://owned.example/FUZZ", "input": {"FUZZ": "admin"},
             "status": 403},
            {"url": "https://outside.example/private", "status": 200},
            {"url": "javascript:alert(1)", "status": 200},
        ],
    }), encoding="utf-8")
    adapter = Ffuf()
    adapter._o = str(output)
    ctx = SimpleNamespace(scope=Scope(allow=["owned.example"]))

    results = adapter.parse("", Target(host="owned.example"), ctx)

    assert results == [
        Target(host="owned.example", scheme="https", path="/admin"),
    ]
    assert not output.exists()


def test_stage_status_aggregation_does_not_report_failed_adapters_as_completed():
    assert _aggregate_status(["failed", "unavailable_dependency"]) == "failed"
    assert _aggregate_status(["completed", "unavailable_dependency"]) == "partially_completed"
    assert _aggregate_status(["unavailable_dependency"]) == "unavailable_dependency"
    assert _aggregate_status(["skipped", "unavailable_dependency"]) == "unavailable_dependency"
    assert _aggregate_status(["skipped"]) == "skipped"
