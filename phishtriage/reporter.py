"""Geracao de relatorios de triagem (Markdown e JSON) com defanging e mascaramento LGPD."""

from dataclasses import asdict
import json
import re
from typing import Any

from phishtriage.intel import EnrichmentResult
from phishtriage.parser import ParsedEmail, URL_REGEX
from phishtriage.scoring import RiskAssessment

CPF_PATTERN = re.compile(r"\b\d{3}\.?\d{3}\.?\d{3}-?\d{2}\b")
EMAIL_PATTERN = re.compile(r"\b([A-Za-z0-9._%+-]{1,64})@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
PHONE_PATTERN = re.compile(r"(?:\+?55\s?)?(?:\(\d{2}\)|\b\d{2})\s?\d{4,5}-?\d{4}\b")


def defang_ioc(value: str) -> str:
    """Neutraliza URLs, dominios e IPs para evitar cliques acidentais em tickets."""
    out = value.replace("https://", "hxxps://").replace("http://", "hxxp://")
    return out.replace(".", "[.]")


def sanitize_markdown_text(text: str) -> str:
    """Remove quebras/caracteres de controle que poderiam quebrar tabelas ou injetar Markdown."""
    cleaned = re.sub(r"[\r\n\t]+", " ", text)
    return cleaned.replace("|", "\\|").replace("`", "'").strip()


def mask_email_address(address: str) -> str:
    """Mascara parte local do e-mail preservando dominio para analise tecnica."""
    if "@" not in address:
        return address
    local, domain = address.split("@", 1)
    if len(local) <= 2:
        masked_local = "*" * len(local)
    else:
        masked_local = f"{local[0]}{'*' * (len(local) - 2)}{local[-1]}"
    return f"{masked_local}@{domain}"


def mask_pii_text(text: str) -> str:
    """Anonimiza CPFs, telefones e e-mails em trechos livres (LGPD Art. 46)."""
    masked = CPF_PATTERN.sub("***.***.***-**", text)
    masked = PHONE_PATTERN.sub("(**) *****-****", masked)
    masked = EMAIL_PATTERN.sub(lambda m: mask_email_address(m.group(0)), masked)
    masked = URL_REGEX.sub(lambda m: defang_ioc(m.group(0)), masked)
    return masked


def build_json_report(
    parsed: ParsedEmail,
    intel: EnrichmentResult,
    risk: RiskAssessment,
    mask_pii: bool = True,
) -> str:
    """Serializa o relatorio completo em JSON estruturado."""
    to_list = [mask_email_address(a) if mask_pii else a for a in parsed.to_addresses]
    snippet = mask_pii_text(parsed.body_text_snippet) if mask_pii else parsed.body_text_snippet

    payload: dict[str, Any] = {
        "file_name": parsed.file_name,
        "risk": asdict(risk),
        "email": {
            "subject": parsed.subject,
            "from_address": parsed.from_address,
            "to_addresses": to_list,
            "reply_to_address": parsed.reply_to_address,
            "return_path_address": parsed.return_path_address,
            "date": parsed.date,
            "message_id": parsed.message_id,
            "auth": asdict(parsed.auth),
            "public_ips_defanged": [defang_ioc(ip) for ip in parsed.public_ips],
            "urls_defanged": [defang_ioc(u) for u in parsed.urls],
            "domains_defanged": [defang_ioc(d) for d in parsed.domains],
            "attachments": [asdict(a) for a in parsed.attachments],
            "body_snippet": snippet,
        },
        "threat_intel": {
            "findings": [
                {
                    **asdict(f),
                    "ioc_value_defanged": defang_ioc(f.ioc_value) if f.ioc_type in {"ip", "url"} else f.ioc_value,
                }
                for f in intel.findings
            ],
            "warnings": intel.warnings,
        },
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def build_markdown_ticket(
    parsed: ParsedEmail,
    intel: EnrichmentResult,
    risk: RiskAssessment,
    mask_pii: bool = True,
) -> str:
    """Gera ticket de triagem SOC N1 em Markdown pronto para colar em chamados."""
    recipients = [mask_email_address(a) if mask_pii else a for a in parsed.to_addresses]
    snippet = mask_pii_text(parsed.body_text_snippet) if mask_pii else parsed.body_text_snippet

    lines: list[str] = [
        f"# Relatorio de Triagem de Phishing: {sanitize_markdown_text(parsed.file_name)}",
        "",
        f"- **Veredicto:** `{risk.verdict}`",
        f"- **Severidade:** `{risk.severity}` (Score: `{risk.score}/100`)",
        f"- **MITRE ATT&CK:** {', '.join(f'`{t}`' for t in risk.mitre_techniques)}",
        "",
        "## 1. Metadados do E-mail",
        f"- **Assunto:** {sanitize_markdown_text(parsed.subject)}",
        f"- **De (From):** `{sanitize_markdown_text(parsed.from_address) or 'N/A'}`",
        f"- **Para (To):** {', '.join(f'`{sanitize_markdown_text(r)}`' for r in recipients) or 'N/A'}",
        f"- **Reply-To:** `{sanitize_markdown_text(parsed.reply_to_address) or 'N/A'}`",
        f"- **Return-Path:** `{sanitize_markdown_text(parsed.return_path_address) or 'N/A'}`",
        f"- **Data:** {sanitize_markdown_text(parsed.date) or 'N/A'}",
        "",
        "## 2. Autenticacao e Alinhamento",
        f"- **SPF:** `{parsed.auth.spf}` | Alinhado: `{parsed.auth.spf_aligned}`",
        f"- **DKIM:** `{parsed.auth.dkim}` (d=`{parsed.auth.dkim_domain or 'N/A'}`) | Alinhado: `{parsed.auth.dkim_aligned}`",
        f"- **DMARC:** `{parsed.auth.dmarc}`",
        f"- **Divergencia Reply-To:** `{parsed.auth.reply_to_mismatch}`",
        "",
        "## 3. Fatores de Risco Identificados",
    ]

    if risk.reasons:
        lines.extend(f"- {sanitize_markdown_text(r)}" for r in risk.reasons)
    else:
        lines.append("- Nenhum indicador suspeito relevante identificado.")

    lines.extend(["", "## 4. IOCs Extraidos (Defanged)"])
    lines.append(
        "- **IPs Publicos (Received):** "
        + (", ".join(f"`{defang_ioc(ip)}`" for ip in parsed.public_ips) or "Nenhum")
    )
    lines.append(
        "- **URLs:** "
        + (", ".join(f"`{defang_ioc(u)}`" for u in parsed.urls) or "Nenhuma")
    )

    if parsed.attachments:
        lines.extend(["", "### Anexos", "| Arquivo | Extensao | Magic Bytes | Spoof? | SHA-256 |", "| :--- | :--- | :--- | :--- | :--- |"])
        for att in parsed.attachments:
            lines.append(
                f"| {sanitize_markdown_text(att.filename)} | `{att.extension or 'N/A'}` | `{att.detected_magic}` | `{att.extension_mismatch}` | `{att.sha256}` |"
            )

    if intel.findings:
        lines.extend(["", "## 5. Enriquecimento Threat Intel", "| Provedor | Tipo | IOC | Status | Resumo |", "| :--- | :--- | :--- | :--- | :--- |"])
        for f in intel.findings:
            status = "MALICIOSO" if f.malicious else ("SUSPEITO" if f.suspicious else "LIMPO/NAO_CLASSIFICADO")
            ioc_disp = defang_ioc(f.ioc_value) if f.ioc_type in {"ip", "url"} else f.ioc_value
            lines.append(
                f"| {f.provider} | `{f.ioc_type}` | `{sanitize_markdown_text(ioc_disp)}` | `{status}` | {sanitize_markdown_text(f.summary)} |"
            )

    if intel.warnings:
        lines.extend(["", "### Avisos Operacionais"])
        lines.extend(f"- {sanitize_markdown_text(w)}" for w in intel.warnings)

    lines.extend(["", "## 6. Acoes Recomendadas (SOC N1)"])
    lines.extend(f"1. {a}" for a in risk.recommended_actions)

    if snippet:
        lines.extend(["", "## 7. Trecho Sanitizado do Corpo", f"> {sanitize_markdown_text(snippet)}"])

    return "\n".join(lines) + "\n"
