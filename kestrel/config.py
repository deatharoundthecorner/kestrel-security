from pathlib import Path

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_prefix="KESTREL_", extra="ignore")

    db_path: Path = Path("kestrel.db")
    artifacts: Path = Path("artifacts")
    ca_bundle: Path | None = None
    dashboard_token: str = ""
    global_rps: float = 5.0
    per_host_rps: float = 2.0
    max_parallel_jobs: int = 8
    max_concurrent_scans: int = 2
    job_timeout: int = 1800
    intrusive: bool = False
    allow_external_scanners: bool = False
    dry_run: bool = False
    authz_threshold: float = 0.72
    interactsh_server: str = "oast.pro"
    interactsh_token: str = ""
    llm_base_url: str = "https://api.venice.ai/api/v1"
    llm_api_key: str = ""
    llm_model: str = ""
    user_agent: str = "kestrel/0.3"
    request_timeout: int = 15
    subfinder_path: Path | None = None
    naabu_path: Path | None = None
    nmap_path: Path | None = None
    httpx_path: Path | None = None
    katana_path: Path | None = None
    ffuf_path: Path | None = None
    nuclei_path: Path | None = None
    nikto_path: Path | None = None
    perl_path: Path | None = None
    sqlmap_path: Path | None = None
    sqlmap_python_path: Path | None = None
    dalfox_path: Path | None = None
    interactsh_path: Path | None = None

    @field_validator("ca_bundle", mode="before")
    @classmethod
    def empty_ca_bundle_is_unset(cls, value):
        return None if value == "" else value

    def ensure_dirs(self) -> None:
        self.artifacts.mkdir(parents=True, exist_ok=True)


settings = Settings()
