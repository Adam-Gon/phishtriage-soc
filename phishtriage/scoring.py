"""Motor de pontuacao transparente e recomendacao de acoes para SOC N1."""

from dataclasses import dataclass, field

from phishtriage.intel import EnrichmentResult
from phishtriage.parser import ParsedEmail


@dataclass
class RiskAssessment:
    """Resultado consolidado da triagem de risco."""

    score: int  # 0 a 100
    severity: str  # BAIXO | MEDIO | ALTO | CRITICO
    verdict: str  # FALSO_POSITIVO_PROVAVEL | SUSPEITO | PHISHING_PROVAVEL
    mitre_techniques: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    recommended_actions: list[str] = field(default_factory=list)


def evaluate_risk(parsed: ParsedEmail, intel: EnrichmentResult) -> RiskAssessment:
    """Calcula pontuacao auditavel com base em autenticacao, anexos, URLs e Threat Intel."""
    score = 0
    reasons: list[str] = []
    techniques: list[str] = ["T1566 - Phishing"]

    auth = parsed.auth
    if auth.spf in {"fail", "softfail"}:
        score += 20
        reasons.append(f"Falha de SPF ({auth.spf})")
    if auth.dkim == "fail":
        score += 20
        reasons.append("Falha de assinatura DKIM")
    if auth.dmarc == "fail":
        score += 20
        reasons.append("Falha de politica DMARC")
    if auth.from_domain and auth.return_path_domain and not auth.spf_aligned:
        score += 10
        reasons.append(
            f"Desalinhamento SPF: From ({auth.from_domain}) != Return-Path ({auth.return_path_domain})"
        )
    if auth.reply_to_mismatch:
        score += 15
        reasons.append(
            f"Reply-To divergente do remetente: {auth.reply_to_domain} != {auth.from_domain}"
        )

    if parsed.urls:
        techniques.append("T1566.002 - Spearphishing Link")
        for url in parsed.urls:
            if url.lower().startswith("http://"):
                score += 10
                reasons.append("Presenca de URL sem criptografia TLS (http://)")
                break

    if parsed.attachments:
        techniques.append("T1566.001 - Spearphishing Attachment")
        for att in parsed.attachments:
            if att.extension_mismatch:
                score += 35
                reasons.append(
                    f"Anexo com spoof de extensao ({att.filename}: magic={att.detected_magic})"
                )
            if att.high_risk_extension:
                score += 25
                reasons.append(f"Anexo com extensao de alto risco ({att.filename})")

    for finding in intel.findings:
        if finding.malicious:
            score += 40
            reasons.append(
                f"Threat Intel malicioso ({finding.provider} / {finding.ioc_type}): {finding.summary}"
            )
        elif finding.suspicious:
            score += 20
            reasons.append(
                f"Threat Intel suspeito ({finding.provider} / {finding.ioc_type}): {finding.summary}"
            )

    score = min(100, score)

    if score >= 70:
        severity = "CRITICO"
        verdict = "PHISHING_PROVAVEL"
        actions = [
            "Bloquear dominio/remetente e IOCs no gateway de e-mail e proxy/firewall.",
            "Verificar no SIEM/EDR se algum usuario clicou nos links ou executou o anexo.",
            "Remover mensagens similares das caixas de entrada (purge) e escalar para N2 se houver clique.",
        ]
    elif score >= 40:
        severity = "ALTO"
        verdict = "PHISHING_PROVAVEL"
        actions = [
            "Colocar e-mail em quarentena preventiva e notificar o usuario para nao interagir.",
            "Validar reputacao das URLs/dominios em sandbox isolada antes de liberar.",
            "Monitorar logs de autenticacao do destinatario nas proximas 24h.",
        ]
    elif score >= 20:
        severity = "MEDIO"
        verdict = "SUSPEITO"
        actions = [
            "Confirmar legitimidade com o remetente por canal alternativo (fora do e-mail).",
            "Revisar manualmente o corpo HTML e cabecalhos Received antes de liberar.",
        ]
    else:
        severity = "BAIXO"
        verdict = "FALSO_POSITIVO_PROVAVEL"
        actions = [
            "Sem indicadores criticos no momento. Documentar triagem e encerrar chamado caso nao haja contexto suspeito adicional.",
        ]

    return RiskAssessment(
        score=score,
        severity=severity,
        verdict=verdict,
        mitre_techniques=list(dict.fromkeys(techniques)),
        reasons=reasons,
        recommended_actions=actions,
    )
