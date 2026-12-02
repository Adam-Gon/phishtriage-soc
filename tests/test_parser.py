"""Testes unitarios do parser seguro de .eml."""

from pathlib import Path
import pytest

from phishtriage.parser import parse_eml_file


SAMPLES_DIR = Path(__file__).resolve().parent.parent / "samples"


def test_parse_phishing_sample_detects_auth_fail_ips_urls_and_spoof() -> None:
    parsed = parse_eml_file(SAMPLES_DIR / "phishing_simulado.eml", allowed_root=SAMPLES_DIR)

    assert parsed.auth.spf == "fail"
    assert parsed.auth.dkim == "fail"
    assert parsed.auth.dmarc == "fail"
    assert parsed.auth.spf_aligned is False
    assert parsed.auth.reply_to_mismatch is True

    # Ordem bottom-up: IP publico de origem (93.184.216.34) deve aparecer primeiro (10.10.0.10 e privado)
    assert parsed.public_ips == ["93.184.216.34"]
    assert "http://login-verificacao.example.org/atualizar" in parsed.urls

    assert len(parsed.attachments) == 1
    att = parsed.attachments[0]
    assert att.filename == "boleto_urgente.pdf"
    assert att.detected_magic == "pe_executable"
    assert att.extension_mismatch is True


def test_parse_legitimate_sample_is_aligned() -> None:
    parsed = parse_eml_file(SAMPLES_DIR / "legitimo_corporativo.eml", allowed_root=SAMPLES_DIR)

    assert parsed.auth.spf == "pass"
    assert parsed.auth.dkim == "pass"
    assert parsed.auth.dmarc == "pass"
    assert parsed.auth.spf_aligned is True
    assert parsed.auth.dkim_aligned is True
    assert parsed.auth.reply_to_mismatch is False
    assert parsed.attachments == []


def test_path_traversal_is_blocked(tmp_path: Path) -> None:
    outside_file = tmp_path / "fora.eml"
    outside_file.write_text("Subject: teste\n\noi", encoding="utf-8")

    with pytest.raises(ValueError, match="fora do diretorio permitido"):
        parse_eml_file(outside_file, allowed_root=SAMPLES_DIR)
