"""Clientes de Threat Intelligence (VirusTotal, AbuseIPDB, URLhaus) com rate limit."""

from dataclasses import dataclass, field
import time
from typing import Any
import requests

from phishtriage.cache import ThreatIntelCache
from phishtriage.config import Settings
from phishtriage.parser import ParsedEmail


@dataclass
class IocFinding:
    """Resultado normalizado de enriquecimento de um IOC."""

    ioc_type: str  # ip | url | sha256
    ioc_value: str
    provider: str
    malicious: bool
    suspicious: bool
    summary: str
    raw_score: int = 0
    cached: bool = False


@dataclass
class EnrichmentResult:
    """Colecao de achados de Threat Intel e avisos operacionais."""

    findings: list[IocFinding] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


class ThreatIntelClient:
    """Orquestra consultas gratuitas com cache SQLite e controle simples de rate limit."""

    def __init__(self, settings: Settings, cache: ThreatIntelCache | None = None) -> None:
        self.settings = settings
        self.cache = cache or ThreatIntelCache(
            db_path=settings.cache_db_path,
            ttl_seconds=settings.cache_ttl_seconds,
        )
        self._last_vt_call = 0.0

    def _respect_vt_rate_limit(self) -> None:
        # Plano gratuito do VirusTotal permite 4 req/min (15s entre chamadas).
        elapsed = time.monotonic() - self._last_vt_call
        if self._last_vt_call > 0 and elapsed < 15.0:
            time.sleep(15.0 - elapsed)
        self._last_vt_call = time.monotonic()

    def check_ip_abuseipdb(self, ip: str) -> IocFinding:
        cached = self.cache.get("abuseipdb", "ip", ip)
        if cached is not None:
            score = int(cached.get("abuseConfidenceScore", 0))
            return IocFinding(
                ioc_type="ip",
                ioc_value=ip,
                provider="AbuseIPDB",
                malicious=score >= 50,
                suspicious=15 <= score < 50,
                summary=f"Abuse score: {score}% (reports: {cached.get('totalReports', 0)})",
                raw_score=score,
                cached=True,
            )

        if not self.settings.abuseipdb_api_key:
            return IocFinding("ip", ip, "AbuseIPDB", False, False, "API key nao configurada (ignorado)")

        resp = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": self.settings.abuseipdb_api_key, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": "90"},
            timeout=10,
        )
        resp.raise_for_status()
        data = resp.json().get("data", {})
        self.cache.set("abuseipdb", "ip", ip, data)

        score = int(data.get("abuseConfidenceScore", 0))
        return IocFinding(
            ioc_type="ip",
            ioc_value=ip,
            provider="AbuseIPDB",
            malicious=score >= 50,
            suspicious=15 <= score < 50,
            summary=f"Abuse score: {score}% (reports: {data.get('totalReports', 0)})",
            raw_score=score,
        )

    def check_url_urlhaus(self, url: str) -> IocFinding:
        cached = self.cache.get("urlhaus", "url", url)
        if cached is not None:
            status = cached.get("query_status", "unknown")
            threat = cached.get("threat", "none")
            is_mal = status == "ok"
            return IocFinding(
                ioc_type="url",
                ioc_value=url,
                provider="URLhaus",
                malicious=is_mal,
                suspicious=False,
                summary=f"status={status}, threat={threat}",
                raw_score=100 if is_mal else 0,
                cached=True,
            )

        headers: dict[str, str] = {}
        if self.settings.urlhaus_auth_key:
            headers["Auth-Key"] = self.settings.urlhaus_auth_key

        resp = requests.post(
            "https://urlhaus-api.abuse.ch/v1/url/",
            headers=headers,
            data={"url": url},
            timeout=10,
        )
        resp.raise_for_status()
        data: dict[str, Any] = resp.json()
        self.cache.set("urlhaus", "url", url, data)

        status = data.get("query_status", "unknown")
        threat = data.get("threat", "none")
        is_mal = status == "ok"
        return IocFinding(
            ioc_type="url",
            ioc_value=url,
            provider="URLhaus",
            malicious=is_mal,
            suspicious=False,
            summary=f"status={status}, threat={threat}",
            raw_score=100 if is_mal else 0,
        )

    def check_hash_virustotal(self, sha256: str) -> IocFinding:
        cached = self.cache.get("virustotal", "sha256", sha256)
        if cached is not None:
            stats = cached.get("last_analysis_stats", {})
            mal = int(stats.get("malicious", 0))
            susp = int(stats.get("suspicious", 0))
            return IocFinding(
                ioc_type="sha256",
                ioc_value=sha256,
                provider="VirusTotal",
                malicious=mal >= 3,
                suspicious=1 <= mal < 3 or susp >= 2,
                summary=f"malicious={mal}, suspicious={susp}",
                raw_score=mal,
                cached=True,
            )

        if not self.settings.vt_api_key:
            return IocFinding("sha256", sha256, "VirusTotal", False, False, "API key nao configurada (ignorado)")

        self._respect_vt_rate_limit()
        resp = requests.get(
            f"https://www.virustotal.com/api/v3/files/{sha256}",
            headers={"x-apikey": self.settings.vt_api_key},
            timeout=10,
        )
        if resp.status_code == 404:
            empty_data = {"last_analysis_stats": {"malicious": 0, "suspicious": 0}}
            self.cache.set("virustotal", "sha256", sha256, empty_data)
            return IocFinding("sha256", sha256, "VirusTotal", False, False, "Hash nao encontrado no VT")

        resp.raise_for_status()
        attrs = resp.json().get("data", {}).get("attributes", {})
        self.cache.set("virustotal", "sha256", sha256, attrs)

        stats = attrs.get("last_analysis_stats", {})
        mal = int(stats.get("malicious", 0))
        susp = int(stats.get("suspicious", 0))
        return IocFinding(
            ioc_type="sha256",
            ioc_value=sha256,
            provider="VirusTotal",
            malicious=mal >= 3,
            suspicious=1 <= mal < 3 or susp >= 2,
            summary=f"malicious={mal}, suspicious={susp}",
            raw_score=mal,
        )

    def enrich_email(self, parsed: ParsedEmail, offline: bool = False) -> EnrichmentResult:
        """Executa enriquecimento de IPs, URLs e hashes extraidos do e-mail."""
        result = EnrichmentResult()
        if offline:
            result.warnings.append("Modo offline ativado: consultas externas de Threat Intel foram puladas.")
            return result

        for ip in parsed.public_ips[:5]:
            try:
                result.findings.append(self.check_ip_abuseipdb(ip))
            except requests.RequestException as exc:
                result.warnings.append(f"Falha ao consultar AbuseIPDB para {ip}: {exc}")

        for url in parsed.urls[:10]:
            try:
                result.findings.append(self.check_url_urlhaus(url))
            except requests.RequestException as exc:
                result.warnings.append(f"Falha ao consultar URLhaus para URL: {exc}")

        for att in parsed.attachments[:5]:
            try:
                result.findings.append(self.check_hash_virustotal(att.sha256))
            except requests.RequestException as exc:
                result.warnings.append(f"Falha ao consultar VirusTotal para {att.filename}: {exc}")

        return result
