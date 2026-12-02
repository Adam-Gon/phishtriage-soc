"""Carregamento seguro de configuracoes via variaveis de ambiente e arquivo .env."""

from dataclasses import dataclass
import os
from pathlib import Path


def load_dotenv_file(dotenv_path: Path) -> None:
    """Carrega pares CHAVE=VALOR de um .env local sem sobrescrever variaveis ja definidas."""
    if not dotenv_path.is_file():
        return
    for raw_line in dotenv_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


@dataclass(frozen=True)
class Settings:
    """Configuracoes de execucao do PhishTriage."""

    vt_api_key: str
    abuseipdb_api_key: str
    urlhaus_auth_key: str
    cache_db_path: Path
    cache_ttl_seconds: int
    mask_pii: bool


def load_settings(base_dir: Path | None = None) -> Settings:
    """Carrega configuracoes do ambiente e do arquivo .env opcional."""
    root = base_dir or Path.cwd()
    load_dotenv_file(root / ".env")

    ttl_raw = os.getenv("PHISHTRIAGE_CACHE_TTL", "86400")
    try:
        ttl = max(60, int(ttl_raw))
    except ValueError:
        ttl = 86400

    mask_raw = os.getenv("PHISHTRIAGE_MASK_PII", "true").lower()
    mask_pii = mask_raw in {"1", "true", "yes", "sim"}

    return Settings(
        vt_api_key=os.getenv("VT_API_KEY", "").strip(),
        abuseipdb_api_key=os.getenv("ABUSEIPDB_API_KEY", "").strip(),
        urlhaus_auth_key=os.getenv("URLHAUS_AUTH_KEY", "").strip(),
        cache_db_path=Path(os.getenv("PHISHTRIAGE_CACHE_DB", "phishtriage_cache.db")),
        cache_ttl_seconds=ttl,
        mask_pii=mask_pii,
    )
