"""Testes de defanging, mascaramento PII (LGPD) e geracao de relatorio."""

from pathlib import Path

from phishtriage.intel import EnrichmentResult
from phishtriage.parser import parse_eml_file
from phishtriage.reporter import build_markdown_ticket, defang_ioc, mask_pii_text
from phishtriage.scoring import evaluate_risk


SAMPLES_DIR = Path(__file__).resolve().parent.parent / "samples"


def test_defang_neutralizes_urls_and_ips() -> None:
    assert defang_ioc("https://evil.example.com/login") == "hxxps://evil[.]example[.]com/login"
    assert defang_ioc("203.0.113.45") == "203[.]0[.]113[.]45"


def test_mask_pii_hides_cpf_phone_and_email() -> None:
    raw = "Cliente joao.silva@empresa.com.br CPF 123.456.789-00 tel (11) 99999-8888"
    masked = mask_pii_text(raw)

    assert "123.456.789-00" not in masked
    assert "99999-8888" not in masked
    assert "joao.silva@" not in masked
    assert "@empresa.com.br" in masked


def test_markdown_ticket_masks_recipient_and_defangs_iocs() -> None:
    parsed = parse_eml_file(SAMPLES_DIR / "phishing_simulado.eml")
    intel = EnrichmentResult()
    risk = evaluate_risk(parsed, intel)
    md = build_markdown_ticket(parsed, intel, risk, mask_pii=True)

    assert "hxxp://login-verificacao[.]example[.]org/atualizar" in md
    assert "93[.]184[.]216[.]34" in md
    assert "123.456.789-00" not in md
    assert "joao.silva@" not in md
