"""Interface de linha de comando (CLI) do PhishTriage SOC."""

import argparse
from pathlib import Path
import sys

from phishtriage.config import load_settings
from phishtriage.intel import ThreatIntelClient
from phishtriage.parser import parse_eml_file
from phishtriage.reporter import build_json_report, build_markdown_ticket
from phishtriage.scoring import evaluate_risk


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="phishtriage",
        description="Triagem automatizada de arquivos .eml para analistas SOC N1.",
    )
    parser.add_argument("eml_file", type=Path, help="Caminho para o arquivo .eml a ser analisado.")
    parser.add_argument(
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        help="Formato de saida do relatorio (padrao: markdown).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Arquivo de destino opcional para salvar o relatorio.",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Executa apenas analise local sem consultar APIs externas.",
    )
    parser.add_argument(
        "--no-mask-pii",
        action="store_true",
        help="Desativa mascaramento de PII (nao recomendado para compartilhamento).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    settings = load_settings()
    mask_pii = settings.mask_pii and not args.no_mask_pii

    try:
        parsed = parse_eml_file(args.eml_file)
    except (FileNotFoundError, ValueError) as exc:
        print(f"Erro ao ler arquivo .eml: {exc}", file=sys.stderr)
        return 1

    intel_client = ThreatIntelClient(settings=settings)
    intel_result = intel_client.enrich_email(parsed, offline=args.offline)
    risk = evaluate_risk(parsed, intel_result)

    if args.format == "json":
        report = build_json_report(parsed, intel_result, risk, mask_pii=mask_pii)
    else:
        report = build_markdown_ticket(parsed, intel_result, risk, mask_pii=mask_pii)

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(report, encoding="utf-8")
        print(f"Relatorio salvo em: {args.output}")
    else:
        print(report)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
