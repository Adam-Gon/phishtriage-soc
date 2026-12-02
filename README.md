# PhishTriage SOC

> **Em resumo simples:** este projeto funciona como um assistente automático de triagem para equipes de segurança (SOC N1). Quando um funcionário recebe um e-mail suspeito, a ferramenta lê o arquivo do e-mail com segurança (sem abrir links nem executar anexos), verifica se o remetente é falso, consulta bases públicas de ameaças e gera um relatório pronto para abertura de chamado.

---

## Quer ver o resultado sem instalar nada? (Leitura de 30 segundos)

Se você é de RH, recrutamento ou gestão e quer ver na prática o que a ferramenta entrega, basta abrir o relatório real gerado por ela no link abaixo:

* **[Ver exemplo real de relatório gerado (`examples/ticket_exemplo.md`)](examples/ticket_exemplo.md)**

Nesse arquivo, você verá como o sistema analisa um e-mail falso simulado (`samples/phishing_simulado.eml`), detecta um programa executável disfarçado de PDF, oculta CPF/telefone/e-mail por privacidade (LGPD) e lista as ações recomendadas para o analista.

---

## Como funciona por dentro

```mermaid
flowchart LR
    A["Arquivo .eml (e-mail suspeito)"] --> B["Leitura Segura em Memória (sem abrir anexos)"]
    B --> C["Cache Local SQLite (evita consultas repetidas)"]
    C -->|Se não estiver no cache| D["Bases Gratuitas (VirusTotal, AbuseIPDB, URLhaus)"]
    D --> C
    C --> E["Cálculo de Risco (0 a 100 + MITRE ATT&CK)"]
    E --> F["Proteção de Dados (mascara CPF, telefone e e-mail)"]
    F --> G["Relatório Pronto para Chamado (Markdown / JSON)"]
```

### Principais recursos técnicos
* **Verificação de autenticidade:** checa SPF, DKIM e DMARC e confirma se o domínio que aparece no campo `De:` (`From`) realmente bate com o domínio de envio (`Return-Path` e `DKIM`) e de resposta (`Reply-To`).
* **Inspeção segura de anexos:** calcula a impressão digital (`SHA-256`) em memória e compara os *magic bytes* (assinatura real do arquivo) com a extensão do nome. Isso pega golpes comuns, como um vírus `.exe` renomeado para `.pdf`.
* **Consulta de reputação com economia de limite:** integra com **VirusTotal**, **AbuseIPDB** e **URLhaus** usando cache local em SQLite (validade de 24h) e pausa automática no VirusTotal (4 consultas/minuto no plano gratuito).
* **Privacidade e Segurança (LGPD e AppSec):** neutraliza links e IPs (`hxxp://`, `[.]`) para ninguém clicar sem querer no chamado, mascara CPF, telefone e e-mail do destinatário (LGPD Art. 46) e bloqueia ataques de leitura indevida de pastas (*path traversal*).

---

## Passo a passo para executar no seu computador

Pré-requisitos: ter o **Git** e o **Python 3.11 ou superior** instalados.

### 1. Baixar o projeto
Abra o terminal (PowerShell no Windows ou Terminal no Linux/Mac) e execute:
```bash
git clone https://github.com/Adam-Gon/phishtriage-soc.git
cd phishtriage-soc
```

### 2. Criar um ambiente isolado e instalar as bibliotecas
O ambiente virtual (`.venv`) cria uma pasta isolada só para este projeto, sem alterar outros programas do computador.

**No Windows (PowerShell):**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```
*(Dica: se o Windows bloquear o comando `Activate.ps1`, não precisa mudar permissões do sistema. Basta usar `.\.venv\Scripts\python.exe` e `.\.venv\Scripts\pytest.exe` no lugar de `python` e `pytest` nos passos abaixo.)*

**No Linux ou macOS:**
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

---

### 3. Testar a ferramenta (Modo Offline, sem cadastro nem internet)
O projeto já traz dois e-mails de exemplo na pasta `samples/` (um phishing simulado e um e-mail legítimo). Para gerar a análise no terminal:

```bash
# Analisar o e-mail de phishing simulado
python -m phishtriage samples/phishing_simulado.eml --offline

# Analisar o e-mail corporativo legítimo
python -m phishtriage samples/legitimo_corporativo.eml --offline
```

Para salvar o resultado em arquivo (Markdown ou JSON):
```bash
python -m phishtriage samples/phishing_simulado.eml --offline --format json --output examples/saida.json
```

---

### 4. (Opcional) Usar no Modo Online com Threat Intelligence real
Se quiser consultar a reputação dos IPs, URLs e anexos em tempo real nas APIs gratuitas:
1. Crie uma cópia do arquivo de configuração de exemplo:
   * Windows: `copy .env.example .env`
   * Linux/Mac: `cp .env.example .env`
2. Abra o arquivo `.env` e preencha suas chaves gratuitas do VirusTotal (`VT_API_KEY`) e AbuseIPDB (`ABUSEIPDB_API_KEY`). O arquivo `.env` é ignorado pelo Git para nunca vazar suas senhas.
3. Execute sem a opção `--offline`:
```bash
python -m phishtriage samples/phishing_simulado.eml
```

---

### 5. Rodar os testes automáticos de qualidade
O projeto possui **9 testes automáticos** que validam leitura de cabeçalhos, bloqueio de segurança, cache, pontuação de risco e mascaramento de dados pessoais (LGPD):

```bash
pytest -v
```

Além disso, sempre que uma alteração é enviada ao GitHub, o **GitHub Actions** (`.github/workflows/ci.yml`) cria uma máquina limpa na nuvem e executa esses mesmos testes automaticamente.

---

## Estrutura de pastas
```text
phishtriage-soc/
├── phishtriage/       # Código principal (parser, cache, APIs, scoring, relatório e CLI)
├── samples/           # E-mails .eml sanitizados de exemplo (phishing e legítimo)
├── examples/          # Exemplo real de relatório pronto para chamado
├── tests/             # Testes automatizados (pytest)
├── .github/workflows/ # Esteira de testes automáticos no GitHub Actions
├── .env.example       # Modelo seguro para configurar chaves de API
├── pyproject.toml     # Configuração do pacote e do pytest
└── requirements.txt   # Lista enxuta de dependências (requests e pytest)
```
