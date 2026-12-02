"""Parser seguro de arquivos .eml para triagem de phishing em SOC N1."""

from dataclasses import dataclass, field
from email import policy
from email.message import Message
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser
import hashlib
import ipaddress
import os
from pathlib import Path
import re
from urllib.parse import urlparse

MAX_EML_SIZE_BYTES = 25 * 1024 * 1024  # 25 MB

# Regexes lineares sem quantificadores aninhados para evitar ReDoS
URL_REGEX = re.compile(r"https?://[^\s<>\"'\]\)]+", re.IGNORECASE)
IPV4_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
AUTH_TOKEN_REGEX = re.compile(r"\b(spf|dkim|dmarc)=([a-z0-9_-]+)", re.IGNORECASE)
DKIM_DOMAIN_REGEX = re.compile(r"\bheader\.d=([a-z0-9.-]+)", re.IGNORECASE)

HIGH_RISK_EXTENSIONS = {
    ".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".vbe",
    ".js", ".jse", ".hta", ".iso", ".img", ".lnk", ".wsf", ".html", ".htm", ".svg",
}

MAGIC_SIGNATURES: list[tuple[bytes, str]] = [
    (b"%PDF-", "pdf"),
    (b"MZ", "pe_executable"),
    (b"PK\x03\x04", "zip_or_ooxml"),
    (b"\x4c\x00\x00\x00\x01\x14\x02\x00", "windows_lnk"),
    (b"{\\rtf", "rtf"),
    (b"\x7fELF", "elf_executable"),
    (b"Rar!\x1a\x07", "rar"),
]

EXTENSION_TO_MAGIC: dict[str, set[str]] = {
    ".pdf": {"pdf"},
    ".exe": {"pe_executable"},
    ".dll": {"pe_executable"},
    ".scr": {"pe_executable"},
    ".zip": {"zip_or_ooxml"},
    ".docx": {"zip_or_ooxml"},
    ".xlsx": {"zip_or_ooxml"},
    ".pptx": {"zip_or_ooxml"},
    ".docm": {"zip_or_ooxml"},
    ".xlsm": {"zip_or_ooxml"},
    ".lnk": {"windows_lnk"},
    ".rtf": {"rtf"},
    ".rar": {"rar"},
}


class _LinkExtractor(HTMLParser):
    """Extrai links de tags HTML sem executar scripts."""

    def __init__(self) -> None:
        super().__init__()
        self.urls: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = dict(attrs)
        for key in ("href", "action", "src"):
            val = attr_map.get(key)
            if val and val.lower().startswith(("http://", "https://")):
                self.urls.append(val.strip())


@dataclass
class AttachmentInfo:
    """Metadados seguros de anexo sem gravacao em disco."""

    filename: str
    extension: str
    content_type: str
    size_bytes: int
    sha256: str
    detected_magic: str
    extension_mismatch: bool
    high_risk_extension: bool


@dataclass
class AuthStatus:
    """Resultado de autenticacao e alinhamento de dominio."""

    spf: str = "none"
    dkim: str = "none"
    dmarc: str = "none"
    dkim_domain: str = ""
    from_domain: str = ""
    return_path_domain: str = ""
    reply_to_domain: str = ""
    spf_aligned: bool = False
    dkim_aligned: bool = False
    reply_to_mismatch: bool = False


@dataclass
class ParsedEmail:
    """Estrutura normalizada de um arquivo .eml analisado."""

    file_name: str
    subject: str
    from_address: str
    to_addresses: list[str]
    reply_to_address: str
    return_path_address: str
    date: str
    message_id: str
    auth: AuthStatus
    received_hops_bottom_up: list[str] = field(default_factory=list)
    public_ips: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    attachments: list[AttachmentInfo] = field(default_factory=list)
    body_text_snippet: str = ""


def _extract_domain(address: str) -> str:
    if "@" not in address:
        return ""
    return address.rsplit("@", 1)[-1].strip().lower()


def _sanitize_filename(name: str | None) -> str:
    if not name:
        return "sem_nome.bin"
    base = os.path.basename(name.replace("\\", "/"))
    cleaned = re.sub(r"[\x00-\x1f\x7f]", "", base).strip()
    return cleaned or "sem_nome.bin"


def _detect_magic(payload: bytes) -> str:
    head = payload[:64]
    for sig, label in MAGIC_SIGNATURES:
        if head.startswith(sig):
            return label
    stripped = head.lstrip().lower()
    if stripped.startswith((b"<!doctype html", b"<html")):
        return "html"
    if stripped.startswith(b"<svg"):
        return "svg"
    return "unknown"


def _extract_public_ips(text: str) -> list[str]:
    ips: list[str] = []
    for match in IPV4_REGEX.findall(text):
        try:
            ip_obj = ipaddress.ip_address(match)
        except ValueError:
            continue
        if ip_obj.is_global and match not in ips:
            ips.append(match)
    return ips


def _parse_auth(msg: Message, from_domain: str, return_path_domain: str, reply_to_domain: str) -> AuthStatus:
    auth_headers = msg.get_all("Authentication-Results", [])
    combined = " ".join(str(h) for h in auth_headers)

    status = AuthStatus(
        from_domain=from_domain,
        return_path_domain=return_path_domain,
        reply_to_domain=reply_to_domain,
    )

    for proto, result in AUTH_TOKEN_REGEX.findall(combined):
        proto_l = proto.lower()
        res_l = result.lower()
        if proto_l == "spf" and status.spf == "none":
            status.spf = res_l
        elif proto_l == "dkim" and status.dkim == "none":
            status.dkim = res_l
        elif proto_l == "dmarc" and status.dmarc == "none":
            status.dmarc = res_l

    if status.spf == "none":
        received_spf = str(msg.get("Received-SPF", "")).strip().lower()
        if received_spf:
            first_word = received_spf.split()[0]
            if first_word in {"pass", "fail", "softfail", "neutral", "none", "temperror", "permerror"}:
                status.spf = first_word

    dkim_match = DKIM_DOMAIN_REGEX.search(combined)
    if dkim_match:
        status.dkim_domain = dkim_match.group(1).lower()

    if from_domain:
        status.spf_aligned = bool(
            return_path_domain and (
                return_path_domain == from_domain or return_path_domain.endswith(f".{from_domain}")
            )
        )
        status.dkim_aligned = bool(
            status.dkim_domain and (
                status.dkim_domain == from_domain or status.dkim_domain.endswith(f".{from_domain}")
            )
        )
        status.reply_to_mismatch = bool(
            reply_to_domain and reply_to_domain != from_domain and not reply_to_domain.endswith(f".{from_domain}")
        )

    return status


def parse_eml_file(eml_path: Path, allowed_root: Path | None = None) -> ParsedEmail:
    """Le e analisa um arquivo .eml com validacao de caminho e tamanho."""
    resolved = eml_path.resolve()
    if allowed_root is not None:
        root_resolved = allowed_root.resolve()
        if not resolved.is_relative_to(root_resolved):
            raise ValueError(f"Caminho fora do diretorio permitido: {eml_path}")

    if not resolved.is_file():
        raise FileNotFoundError(f"Arquivo .eml nao encontrado: {eml_path}")

    size = resolved.stat().st_size
    if size > MAX_EML_SIZE_BYTES:
        raise ValueError(f"Arquivo excede o limite de {MAX_EML_SIZE_BYTES} bytes.")

    raw_bytes = resolved.read_bytes()
    return parse_eml_bytes(raw_bytes, file_name=resolved.name)


def parse_eml_bytes(raw_bytes: bytes, file_name: str = "sample.eml") -> ParsedEmail:
    """Analisa bytes de um .eml em memoria sem gravar anexos em disco."""
    msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)

    from_addr = parseaddr(str(msg.get("From", "")))[1].lower()
    reply_to_addr = parseaddr(str(msg.get("Reply-To", "")))[1].lower()
    return_path_addr = parseaddr(str(msg.get("Return-Path", "")))[1].lower()
    to_addrs = [addr.lower() for _, addr in getaddresses(msg.get_all("To", [])) if addr]

    from_domain = _extract_domain(from_addr)
    return_path_domain = _extract_domain(return_path_addr)
    reply_to_domain = _extract_domain(reply_to_addr)

    auth = _parse_auth(msg, from_domain, return_path_domain, reply_to_domain)

    # Received vem do topo (mais recente) para baixo (origem) -> invertemos para bottom-up
    received_raw = [str(r).strip() for r in msg.get_all("Received", [])]
    received_bottom_up = list(reversed(received_raw))

    public_ips: list[str] = []
    for hop in received_bottom_up:
        for ip in _extract_public_ips(hop):
            if ip not in public_ips:
                public_ips.append(ip)

    urls: list[str] = []
    text_chunks: list[str] = []
    attachments: list[AttachmentInfo] = []

    for part in msg.walk():
        if part.is_multipart():
            continue

        disposition = (part.get_content_disposition() or "").lower()
        filename_raw = part.get_filename()
        ctype = part.get_content_type()

        if disposition == "attachment" or filename_raw:
            payload = part.get_payload(decode=True) or b""
            safe_name = _sanitize_filename(filename_raw)
            ext = Path(safe_name).suffix.lower()
            detected_magic = _detect_magic(payload)
            expected_magics = EXTENSION_TO_MAGIC.get(ext)
            mismatch = bool(expected_magics and detected_magic != "unknown" and detected_magic not in expected_magics)
            attachments.append(
                AttachmentInfo(
                    filename=safe_name,
                    extension=ext,
                    content_type=ctype,
                    size_bytes=len(payload),
                    sha256=hashlib.sha256(payload).hexdigest(),
                    detected_magic=detected_magic,
                    extension_mismatch=mismatch,
                    high_risk_extension=ext in HIGH_RISK_EXTENSIONS,
                )
            )
            continue

        try:
            content = part.get_content()
        except Exception:
            payload = part.get_payload(decode=True) or b""
            content = payload.decode("utf-8", errors="replace")

        if not isinstance(content, str):
            continue

        if ctype == "text/plain":
            text_chunks.append(content)
            for u in URL_REGEX.findall(content):
                cleaned_u = u.rstrip(".,;:")
                if cleaned_u not in urls:
                    urls.append(cleaned_u)
        elif ctype == "text/html":
            extractor = _LinkExtractor()
            extractor.feed(content)
            for u in extractor.urls:
                if u not in urls:
                    urls.append(u)
            for u in URL_REGEX.findall(content):
                cleaned_u = u.rstrip(".,;:")
                if cleaned_u not in urls:
                    urls.append(cleaned_u)

    domains: list[str] = []
    for u in urls:
        parsed_u = urlparse(u)
        host = (parsed_u.hostname or "").lower()
        if host and host not in domains:
            domains.append(host)
        for ip in _extract_public_ips(host):
            if ip not in public_ips:
                public_ips.append(ip)

    snippet = " ".join(" ".join(text_chunks).split())[:300]

    return ParsedEmail(
        file_name=file_name,
        subject=str(msg.get("Subject", "(sem assunto)")),
        from_address=from_addr,
        to_addresses=to_addrs,
        reply_to_address=reply_to_addr,
        return_path_address=return_path_addr,
        date=str(msg.get("Date", "")),
        message_id=str(msg.get("Message-ID", "")),
        auth=auth,
        received_hops_bottom_up=received_bottom_up,
        public_ips=public_ips,
        urls=urls,
        domains=domains,
        attachments=attachments,
        body_text_snippet=snippet,
    )
