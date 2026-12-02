"""Testes do cache SQLite e do motor de pontuacao de risco."""

from pathlib import Path

from phishtriage.cache import ThreatIntelCache
from phishtriage.intel import EnrichmentResult, IocFinding
from phishtriage.parser import parse_eml_file
from phishtriage.scoring import evaluate_risk


SAMPLES_DIR = Path(__file__).resolve().parent.parent / "samples"


def test_sqlite_cache_hit_and_ttl_expiration(tmp_path: Path) -> None:
    db_path = tmp_path / "cache.db"
    cache = ThreatIntelCache(db_path=db_path, ttl_seconds=3600)
    cache.set("urlhaus", "url", "http://evil.example", {"query_status": "ok"})

    hit = cache.get("urlhaus", "url", "http://evil.example")
    assert hit == {"query_status": "ok"}

    expired_cache = ThreatIntelCache(db_path=db_path, ttl_seconds=-1)
    assert expired_cache.get("urlhaus", "url", "http://evil.example") is None


def test_scoring_critical_on_phishing_sample() -> None:
    parsed = parse_eml_file(SAMPLES_DIR / "phishing_simulado.eml")
    intel = EnrichmentResult(
        findings=[
            IocFinding("url", "http://login-verificacao.example.org/atualizar", "URLhaus", True, False, "status=ok")
        ]
    )
    risk = evaluate_risk(parsed, intel)

    assert risk.score >= 70
    assert risk.severity == "CRITICO"
    assert risk.verdict == "PHISHING_PROVAVEL"
    assert any("T1566" in t for t in risk.mitre_techniques)


def test_scoring_low_on_legitimate_sample() -> None:
    parsed = parse_eml_file(SAMPLES_DIR / "legitimo_corporativo.eml")
    risk = evaluate_risk(parsed, EnrichmentResult())

    assert risk.score < 20
    assert risk.severity == "BAIXO"
    assert risk.verdict == "FALSO_POSITIVO_PROVAVEL"
