# Relatorio de Triagem de Phishing: phishing_simulado.eml

- **Veredicto:** `PHISHING_PROVAVEL`
- **Severidade:** `CRITICO` (Score: `100/100`)
- **MITRE ATT&CK:** `T1566 - Phishing`, `T1566.002 - Spearphishing Link`, `T1566.001 - Spearphishing Attachment`

## 1. Metadados do E-mail
- **Assunto:** URGENTE: Atualize seu boleto vencido hoje
- **De (From):** `financeiro@banco-exemplo.com.br`
- **Para (To):** `j********a@empresa-exemplo.com.br`
- **Reply-To:** `coleta-dados@evil-phish.example.org`
- **Return-Path:** `bounce@mailer-externo.example.net`
- **Data:** Wed, 02 Dec 2026 10:14:50 -0300

## 2. Autenticacao e Alinhamento
- **SPF:** `fail` | Alinhado: `False`
- **DKIM:** `fail` (d=`mailer-externo.example.net`) | Alinhado: `False`
- **DMARC:** `fail`
- **Divergencia Reply-To:** `True`

## 3. Fatores de Risco Identificados
- Falha de SPF (fail)
- Falha de assinatura DKIM
- Falha de politica DMARC
- Desalinhamento SPF: From (banco-exemplo.com.br) != Return-Path (mailer-externo.example.net)
- Reply-To divergente do remetente: evil-phish.example.org != banco-exemplo.com.br
- Presenca de URL sem criptografia TLS (http://)
- Anexo com spoof de extensao (boleto_urgente.pdf: magic=pe_executable)

## 4. IOCs Extraidos (Defanged)
- **IPs Publicos (Received):** `93[.]184[.]216[.]34`
- **URLs:** `hxxp://login-verificacao[.]example[.]org/atualizar`

### Anexos
| Arquivo | Extensao | Magic Bytes | Spoof? | SHA-256 |
| :--- | :--- | :--- | :--- | :--- |
| boleto_urgente.pdf | `.pdf` | `pe_executable` | `True` | `e26cf1e145466d06c701aaa901fdc0995c1d452a12bffb401d6e463067edeb62` |

### Avisos Operacionais
- Modo offline ativado: consultas externas de Threat Intel foram puladas.

## 6. Acoes Recomendadas (SOC N1)
1. Bloquear dominio/remetente e IOCs no gateway de e-mail e proxy/firewall.
1. Verificar no SIEM/EDR se algum usuario clicou nos links ou executou o anexo.
1. Remover mensagens similares das caixas de entrada (purge) e escalar para N2 se houver clique.

## 7. Trecho Sanitizado do Corpo
> Prezado cliente Joao (CPF ***.***.***-**), Seu boleto venceu. Acesse hxxp://login-verificacao[.]example[.]org/atualizar para regularizar. Contato: (**) *****-****.
