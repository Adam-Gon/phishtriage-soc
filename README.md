# PhishTriage SOC

Ferramenta CLI em Python para triagem automatizada de e-mails suspeitos (`.eml`) na rotina de um **SOC N1**, reduzindo o tempo de analise manual e padronizando evidencias para abertura de chamados.

## Problema de Negocio Resolvido
Na operacao diaria de um SOC N1, analistas perdem tempo repetindo etapas manuais para cada e-mail reportado: ler cabecalhos `Received`, validar SPF/DKIM/DMARC e alinhamento de dominio, extrair URLs/IPs/hashes sem clicar acidentalmente e consultar multiplas plataformas de Threat Intelligence.

O **PhishTriage SOC** automatiza esse fluxo de ponta a ponta em memoria (sem gravar anexos em disco), aplica mascaramento de dados pessoais (**LGPD Art. 46**) e gera um relatorio pronto para ticket mapeado ao **MITRE ATT&CK (`T1566`)**.

## Arquitetura

```mermaid
flowchart LR
    A["Arquivo .eml"] --> B["Parser Seguro (Headers, URLs, Magic Bytes, SHA-256)"]
    B --> C["Cache SQLite (TTL)"]
    C -->|Miss| D["APIs Gratuitas (VirusTotal, AbuseIPDB, URLhaus)"]
    D --> C
    C --> E["Motor de Risco (Score + MITRE ATT&CK)"]
    E --> F["Reporter (Defanging + Mascara PII LGPD)"]
    F --> G["Ticket Markdown / JSON"]
```

## Recursos Principais
- **Autenticacao e Alinhamento:** extrai SPF, DKIM e DMARC e valida alinhamento real entre `From`, `Return-Path`, `DKIM d=` e `Reply-To`.
- **Inspecao Segura de Anexos:** calcula SHA-256 em memoria e compara **magic bytes** contra a extensao declarada para detectar *extension spoofing* (ex: executavel PE `MZ` disfarcado de `.pdf`).
- **Threat Intel com Rate Limit e Cache:** consulta VirusTotal, AbuseIPDB e URLhaus respeitando limites gratuitos, com cache local em SQLite e suporte a modo `--offline`.
- **Seguranca e LGPD por Padrao:** defanging automatico de IOCs (`hxxp://`, `[.]`), mascaramento de CPF, telefone e e-mail do destinatario no relatorio, protecao contra path traversal e sanitizacao de Markdown.

## Como Executar

```bash
# 1. Clonar e criar ambiente virtual
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -r requirements.txt

# 2. (Opcional) Configurar chaves de API gratuitas
cp .env.example .env

# 3. Rodar triagem offline na amostra de phishing simulado
python -m phishtriage samples/phishing_simulado.eml --offline --format markdown

# 4. Salvar relatorio em JSON
python -m phishtriage samples/phishing_simulado.eml --offline --format json --output examples/saida.json
```

## Testes Automatizados

```bash
pytest -v
```

O repositorio tambem conta com workflow do **GitHub Actions** (`.github/workflows/ci.yml`) que executa `pytest` e um teste de fumo da CLI automaticamente a cada `push`.
