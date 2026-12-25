#!/usr/bin/env python3
"""
extract_features.py — Extrae todas las características numéricas de un correo .eml.

Este script es el "traductor" que convierte un correo electrónico
en un conjunto de números que la IA puede entender.

Uso:
    # Analizar un solo correo:
    python extract_features.py /ruta/al/correo.eml

    # Analizar todos los .eml de una carpeta y generar CSV:
    python extract_features.py --batch /ruta/a/carpeta --output features.csv
"""

import email
import re
import sys
import os
import json
import csv
import hashlib
import argparse
from email import policy
from urllib.parse import urlparse
from pathlib import Path

# Importar nuestro módulo de entropía
sys.path.insert(0, os.path.dirname(__file__))
from shannon_entropy import calculate_entropy, calculate_entropy_bytes

# Importar Anti-Clanker (soft-fail si no está disponible)
try:
    from extract_clanker_features import extract_clanker_features
    _CLANKER_FEATS_AVAILABLE = True
except Exception:
    _CLANKER_FEATS_AVAILABLE = False

# Importar motor ClickFix (soft-fail si no está disponible)
try:
    from clickfix_decoder import analyze_clickfix, extract_clickfix_features
    _CLICKFIX_AVAILABLE = True
except Exception:
    _CLICKFIX_AVAILABLE = False

# Importar motor de contenido oculto / prompt injection (soft-fail)
try:
    from hidden_text import extract_hidden_text, extract_hidden_features
    _HIDDEN_TEXT_AVAILABLE = True
except Exception:
    _HIDDEN_TEXT_AVAILABLE = False

# ── Detección de QR (v2.0) — soft-fail si no están disponibles ──
try:
    from qr_decoder import decode_qr_from_bytes, is_available as qr_available
    _QR_AVAILABLE = qr_available()
except Exception:
    _QR_AVAILABLE = False

try:
    from url_resolver import resolve_url, is_shortener
    _RESOLVER_AVAILABLE = True
except Exception:
    _RESOLVER_AVAILABLE = False

# Tipos MIME que escaneamos en busca de QR
QR_SCAN_MIME_TYPES = {
    "image/png", "image/jpeg", "image/jpg", "image/gif",
    "image/bmp", "image/webp", "image/tiff",
}

# Configuración del análisis JS (más lento) — controlable vía env var
import os as _os_qr
QR_USE_JS = _os_qr.getenv("QR_USE_JS_RESOLVER", "true").lower() == "true"


def extract_urls(text):
    """Encuentra todas las URLs en un texto."""
    if not text:
        return []
    url_pattern = r'https?://[^\s<>"{}|\\^`\[\]]+'
    return re.findall(url_pattern, text)


def count_special_chars(text):
    """Cuenta caracteres que no son letras, números ni espacios."""
    if not text:
        return 0
    return len(re.findall(r'[^a-zA-Z0-9\s]', text))


def detect_urgency_keywords(text):
    """
    Cuenta palabras que crean sensación de urgencia.
    Los correos de phishing suelen usar estas tácticas.
    """
    keywords = [
        # Español
        "urgente", "inmediato", "acción requerida", "cuenta suspendida",
        "verificar", "confirmar identidad", "haga clic", "en 24 horas",
        "última advertencia", "actúa ya", "su cuenta será",
        "acceso no autorizado", "actividad sospechosa",
        # Inglés
        "urgent", "immediately", "action required", "verify your account",
        "suspended", "click here", "within 24 hours", "last warning",
        "act now", "unauthorized access", "suspicious activity",
        "confirm your identity", "your account will be",
    ]
    text_lower = (text or "").lower()
    return sum(1 for kw in keywords if kw in text_lower)


def check_mismatched_urls(html_body):
    """
    Detecta URLs donde lo que ves no es lo que obtienes.
    Ejemplo: el texto dice "www.banco.com" pero el enlace real
    va a "www.sitio-malicioso.com". Esto es phishing clásico.
    """
    if not html_body:
        return 0
    pattern   = r'<a[^>]*href=["\']([^"\']+)["\'][^>]*>(https?://[^<]+)</a>'
    matches   = re.findall(pattern, html_body, re.IGNORECASE)
    mismatched = 0
    for href, visible_text in matches:
        href_domain    = urlparse(href).netloc.lower()
        visible_domain = urlparse(visible_text).netloc.lower()
        if href_domain and visible_domain and href_domain != visible_domain:
            mismatched += 1
    return mismatched


def get_attachment_risk(filename):
    """
    Puntúa lo peligrosa que es una extensión de archivo.
    Un .exe es mucho más peligroso que un .jpg.
    """
    risk_map = {
        # Muy alto riesgo: ejecutables
        ".exe": 10, ".bat": 10, ".cmd": 10, ".scr": 10, ".com": 10,
        # Alto riesgo: scripts
        ".ps1": 8,  ".vbs": 8,  ".js":  8,  ".jar": 8,  ".py":  7,
        # Riesgo medio: documentos con macros
        ".doc": 6,  ".xls": 6,  ".ppt": 6,
        ".docm": 7, ".xlsm": 7, ".pptm": 7,
        # Riesgo bajo-medio: comprimidos (pueden contener cualquier cosa)
        ".zip": 4,  ".rar": 4,  ".7z":  4,  ".tar": 4,  ".gz":  4,
        # Riesgo bajo: documentos seguros
        ".pdf": 3,
        # Sin riesgo apreciable: imágenes y texto
        ".jpg": 1,  ".jpeg": 1, ".png": 1,  ".gif": 1,
        ".txt": 1,  ".csv": 1,
    }
    ext = os.path.splitext(filename.lower())[1]
    return risk_map.get(ext, 2)


# Límites de seguridad contra DoS por archivos enormes
MAX_EML_SIZE_BYTES = 50 * 1024 * 1024      # 50 MB total por .eml
MAX_ATTACHMENT_SIZE_BYTES = 25 * 1024 * 1024  # 25 MB por adjunto

# Adjuntos que pueden ser páginas señuelo ClickFix
HTML_ATTACHMENT_EXTS = {".html", ".htm", ".xhtml", ".svg"}
HTML_ATTACHMENT_MIME_TYPES = {"text/html", "application/xhtml+xml", "image/svg+xml"}
MAX_HTML_ATTACHMENT_BYTES = 1 * 1024 * 1024  # 1 MB por adjunto HTML


def get_attachment_hashes(part=None, payload=None):
    """
    Calcula los hashes de un adjunto (para enviar a VirusTotal).
    Devuelve MD5, SHA1 y SHA256. Omite adjuntos que excedan el tamaño máximo.
    """
    if payload is None and part is not None:
        payload = part.get_payload(decode=True)
    if not payload:
        return {}
    if len(payload) > MAX_ATTACHMENT_SIZE_BYTES:
        return {
            "md5": "", "sha1": "", "sha256": "",
            "size": len(payload),
            "entropy": 0.0,
            "skipped": True,
            "reason": f"Adjunto excede {MAX_ATTACHMENT_SIZE_BYTES // (1024*1024)} MB",
        }
    return {
        "md5":     hashlib.md5(payload).hexdigest(),
        "sha1":    hashlib.sha1(payload).hexdigest(),
        "sha256":  hashlib.sha256(payload).hexdigest(),
        "size":    len(payload),
        "entropy": calculate_entropy_bytes(payload),
    }


def _scan_part_for_qr_codes(part, payload):
    """
    Escanea una parte MIME (ya decodificada) en busca de códigos QR.
    Devuelve lista de dicts (puede estar vacía).
    """
    if not _QR_AVAILABLE or not payload:
        return []

    ctype = part.get_content_type()
    if ctype not in QR_SCAN_MIME_TYPES:
        return []

    found = []
    cid = part.get("Content-ID", "")
    disp = (part.get("Content-Disposition", "") or "").lower()
    is_inline = bool(cid) or "inline" in disp
    source = part.get_filename() or (f"<inline {cid}>" if cid else f"<{ctype}>")

    qr_payloads = decode_qr_from_bytes(payload)
    if not qr_payloads:
        return []

    for raw in qr_payloads:
        entry = {
            "source_filename": source,
            "is_inline": is_inline,
            "raw_payload": raw,
            "is_url": raw.startswith(("http://", "https://")),
        }
        if entry["is_url"] and _RESOLVER_AVAILABLE:
            try:
                entry["resolution"] = resolve_url(raw, use_js=QR_USE_JS)
            except Exception as e:
                entry["resolution"] = {"error": str(e)[:200], "final": raw}
        found.append(entry)
    return found


def _scan_email_for_qr_codes(msg):
    """
    Wrapper de compatibilidad: recorre el mensaje y escanea partes de imagen.
    """
    if not _QR_AVAILABLE:
        return []
    found = []
    for part in msg.walk():
        ctype = part.get_content_type()
        if ctype not in QR_SCAN_MIME_TYPES:
            continue
        payload = part.get_payload(decode=True)
        if not payload:
            continue
        found.extend(_scan_part_for_qr_codes(part, payload))
    return found


AUTH_METHODS = ("spf", "dkim", "dmarc", "arc")

_AUTH_METHOD_RE = re.compile(
    r'\b(spf|dkim|dmarc|arc)\s*=\s*([a-z]+)', re.IGNORECASE
)

_AUTH_DOMAIN_PATTERNS = (
    re.compile(r'header\.d\s*=\s*([^;\s()]+)', re.IGNORECASE),
    re.compile(r'header\.i\s*=\s*@?([^;\s()]+)', re.IGNORECASE),
    re.compile(r'header\.from\s*=\s*@?([^;\s()]+)', re.IGNORECASE),
    re.compile(r'smtp\.mailfrom\s*=\s*([^;\s()]+)', re.IGNORECASE),
    re.compile(r'smtp\.helo\s*=\s*([^;\s()]+)', re.IGNORECASE),
    re.compile(r'\bdomain\s+of\s+([^;\s()]+)', re.IGNORECASE),
    re.compile(r'envelope-from\s*=?\s*([^;\s()]+)', re.IGNORECASE),
    re.compile(r'\bdomain\s*=\s*([^;\s()]+)', re.IGNORECASE),
    re.compile(r'\bhelo\s*=\s*([^;\s()]+)', re.IGNORECASE),
)

_AUTH_RESULT_SEVERITY = {
    "fail": 6, "permerror": 5, "temperror": 4, "softfail": 3,
    "policy": 2, "neutral": 1, "none": 0, "pass": -1,
}


def _clean_auth_value(value):
    value = (value or "").strip().strip('"').strip("'")
    return value.rstrip(";,.")


def _extract_auth_domain(token):
    for pattern in _AUTH_DOMAIN_PATTERNS:
        match = pattern.search(token)
        if match:
            domain = _clean_auth_value(match.group(1))
            domain = domain.split("@")[-1]
            if domain:
                return domain
    return ""


def _parse_authentication_results(raw_headers):
    """Parsea cabeceras Authentication-Results de forma tolerante.

    Devuelve una lista de dicts con method/result/server/domain/raw.
    """
    details = []
    for hdr in raw_headers:
        text = str(hdr)
        tokens = text.split(";")
        server = tokens[0].strip() if tokens else ""
        seen_in_header = set()
        for token in tokens[1:]:
            for match in _AUTH_METHOD_RE.finditer(token):
                method = match.group(1).lower()
                result = match.group(2).lower()
                domain = _extract_auth_domain(token)
                key = (method, result, domain)
                if key in seen_in_header:
                    continue
                seen_in_header.add(key)
                details.append({
                    "method": method,
                    "result": result,
                    "server": server,
                    "domain": domain,
                    "raw": token.strip()[:500],
                })
    return details


def _parse_received_spf(raw_headers):
    """Extrae resultado/dominio de las cabeceras Received-SPF."""
    details = []
    for hdr in raw_headers:
        text = str(hdr)
        first = text.split(";")[0].strip()
        result = first.split()[0].lower() if first else ""
        if not result:
            continue
        domain = _extract_auth_domain(text)
        details.append({
            "method": "spf",
            "result": result,
            "server": "",
            "domain": domain,
            "raw": text.strip()[:500],
        })
    return details


def _parse_dkim_signatures(raw_headers):
    """Extrae firmas DKIM presentes (dominio y selector) como respaldo."""
    details = []
    for hdr in raw_headers:
        text = str(hdr)
        domain_match = re.search(r'\bd\s*=\s*([^;\s]+)', text)
        selector_match = re.search(r'\bs\s*=\s*([^;\s]+)', text)
        domain = _clean_auth_value(domain_match.group(1)) if domain_match else ""
        selector = _clean_auth_value(selector_match.group(1)) if selector_match else ""
        details.append({
            "method": "dkim",
            "result": "present",
            "server": "",
            "domain": domain,
            "selector": selector,
            "raw": text.strip()[:500],
        })
    return details


def _build_auth_summary(details):
    """Resume el mejor/peor resultado por método para mostrar en la UI."""
    summary = {}
    for method in AUTH_METHODS:
        entries = [d for d in details if d.get("method") == method]
        if not entries:
            summary[method] = {"present": False, "result": "", "domain": ""}
            continue
        worst = min(
            entries,
            key=lambda d: _AUTH_RESULT_SEVERITY.get(d.get("result", ""), 0),
        )
        result = worst.get("result", "")
        domain = worst.get("domain") or next(
            (d.get("domain") for d in entries if d.get("domain")), ""
        )
        summary[method] = {
            "present": True,
            "result": result,
            "domain": domain,
            "pass": 1 if result == "pass" else 0,
            "fail": 1 if result in ("fail", "softfail", "permerror") else 0,
        }
    present = [m for m in AUTH_METHODS if summary[m]["present"]]
    summary["present"] = bool(present)
    summary["any_fail"] = any(summary[m].get("fail") for m in AUTH_METHODS)
    summary["all_pass"] = all(
        summary[m].get("pass") for m in ("spf", "dkim", "dmarc")
        if summary[m]["present"]
    ) and bool(summary["spf"]["present"] and summary["dkim"]["present"]
              and summary["dmarc"]["present"])
    return summary


def _collect_raw_headers(msg, max_value_len=2000, max_per_name=3):
    """Recopila cabeceras relevantes (acotadas) para auditoría del correo."""
    names = (
        "Authentication-Results", "Received-SPF", "DKIM-Signature",
        "ARC-Seal", "ARC-Message-Signature", "ARC-Authentication-Results",
        "Return-Path", "Reply-To", "Received",
    )
    collected = {}
    for name in names:
        values = msg.get_all(name) or []
        trimmed = [str(v)[:max_value_len] for v in values[:max_per_name]]
        if trimmed:
            collected[name] = trimmed
    return collected


def _parse_auth_headers(msg):
    """Devuelve (auth_detail, auth_summary, flags) desde las cabeceras."""
    ar_headers = msg.get_all("Authentication-Results") or []
    rspf_headers = msg.get_all("Received-SPF") or []
    dkim_headers = msg.get_all("DKIM-Signature") or []

    details = _parse_authentication_results(ar_headers)
    details += _parse_received_spf(rspf_headers)

    arc_seal = msg.get("ARC-Seal") or ""
    arc_msg = msg.get("ARC-Message-Signature") or ""
    arc_auth = msg.get("ARC-Authentication-Results") or ""
    has_arc_headers = bool(arc_seal or arc_msg or arc_auth)
    if has_arc_headers and "cv=pass" in str(arc_seal).lower():
        details.append({
            "method": "arc", "result": "pass", "server": "",
            "domain": "", "raw": "cv=pass",
        })

    summary = _build_auth_summary(details)

    # Respaldo: firmas DKIM sin resultado en Authentication-Results
    if dkim_headers and not any(d["method"] == "dkim" for d in details):
        present = _parse_dkim_signatures(dkim_headers)
        details.extend(present)
        dk = next(
            (d for d in present if d.get("domain")),
            present[0],
        )
        summary["dkim"] = {
            "present": True,
            "result": "present",
            "domain": dk.get("domain", ""),
            "pass": 0,
            "fail": 0,
        }

    flags = {
        "spf_pass": 1 if summary["spf"].get("pass") else 0,
        "dkim_pass": 1 if summary["dkim"].get("pass") else 0,
        "dmarc_pass": 1 if summary["dmarc"].get("pass") else 0,
        "arc_pass": 1 if summary["arc"].get("pass") else (
            1 if "cv=pass" in str(arc_seal).lower() else 0
        ),
    }
    return details, summary, flags


def extract_features_from_eml(eml_path):
    """
    FUNCIÓN PRINCIPAL: lee un archivo .eml y devuelve un diccionario
    con todas las features numéricas que necesita el modelo.
    """
    file_size = os.path.getsize(eml_path)
    if file_size > MAX_EML_SIZE_BYTES:
        raise ValueError(
            f"Archivo .eml demasiado grande ({file_size / (1024*1024):.1f} MB). "
            f"Máximo permitido: {MAX_EML_SIZE_BYTES // (1024*1024)} MB."
        )

    with open(eml_path, "rb") as f:
        msg = email.message_from_binary_file(f, policy=policy.default)

    # ── Datos básicos del correo ──
    subject     = msg.get("Subject", "") or ""
    from_header = msg.get("From", "")    or ""
    to_header   = msg.get("To", "")      or ""

    # ── Extraer cuerpo, adjuntos y QR en un solo recorrido MIME ──
    MAX_BODY_CHARS = 500_000  # ~1 MB de texto, suficiente para análisis
    MAX_BODY_PART_BYTES = 2 * 1024 * 1024  # 2 MB por parte; si es mayor, omitimos
    body_text_parts = []
    body_html_parts = []
    attachments = []
    attachment_hashes = []
    html_attachments = []
    qr_codes = []

    for part in msg.walk():
        content_type = part.get_content_type()
        filename = part.get_filename()
        ext = os.path.splitext((filename or "").lower())[1]

        is_text_plain = content_type == "text/plain"
        is_text_html = content_type == "text/html"
        is_html_att = bool(filename) and (
            ext in HTML_ATTACHMENT_EXTS or content_type in HTML_ATTACHMENT_MIME_TYPES
        )
        is_qr_image = _QR_AVAILABLE and content_type in QR_SCAN_MIME_TYPES
        is_named_attachment = bool(filename)

        needs_payload = (
            is_text_plain or is_text_html or is_named_attachment or is_qr_image
        )
        payload = part.get_payload(decode=True) if needs_payload else None

        if is_text_plain or is_text_html:
            if payload and len(payload) > MAX_BODY_PART_BYTES:
                text = ""
            else:
                try:
                    text = part.get_content() or ""
                except Exception:
                    # Fallback: decodificar el payload ya obtenido.
                    if payload:
                        charset = part.get_content_charset() or "utf-8"
                        try:
                            text = payload.decode(charset, errors="ignore")
                        except Exception:
                            text = payload.decode("utf-8", errors="ignore")
                    else:
                        text = ""
            if text:
                if is_text_plain:
                    body_text_parts.append(text)
                else:
                    body_html_parts.append(text)

        if is_named_attachment:
            attachments.append(filename)
            hashes = get_attachment_hashes(payload=payload)
            if hashes:
                hashes["filename"] = filename
                attachment_hashes.append(hashes)

            if is_html_att and payload and len(payload) <= MAX_HTML_ATTACHMENT_BYTES:
                content = payload.decode("utf-8", errors="ignore")[:MAX_BODY_CHARS]
                html_attachments.append({"filename": filename, "content": content})

        if is_qr_image and payload:
            qr_codes.extend(_scan_part_for_qr_codes(part, payload))

    body_text = "".join(body_text_parts)
    if len(body_text) > MAX_BODY_CHARS:
        body_text = body_text[:MAX_BODY_CHARS]
    body_html = "".join(body_html_parts)
    if len(body_html) > MAX_BODY_CHARS:
        body_html = body_html[:MAX_BODY_CHARS]

    full_text = body_text if body_text else body_html

    # ── URLs ──
    urls         = extract_urls(full_text)
    url_lengths  = [len(u) for u in urls]
    url_length_avg = sum(url_lengths) / len(url_lengths) if url_lengths else 0.0

    has_attachment     = 1 if attachments else 0
    attachment_ext_risk = max(
        (get_attachment_risk(fn) for fn in attachments), default=0
    )

    # Computar features derivadas de QR
    qr_count = len(qr_codes)
    qr_url_codes = [q for q in qr_codes if q.get("is_url")]
    qr_url_count = len(qr_url_codes)
    qr_in_inline_image = 1 if any(q.get("is_inline") for q in qr_codes) else 0

    qr_redirect_chain_max = 0
    qr_uses_shortener = 0
    qr_uses_js_redirect = 0
    qr_final_urls = []
    qr_domain_mismatch = 0
    qr_url_length_max = 0

    for q in qr_url_codes:
        res = q.get("resolution") or {}
        hop_count = res.get("hop_count", 0)
        qr_redirect_chain_max = max(qr_redirect_chain_max, hop_count)

        if res.get("is_shortener"):
            qr_uses_shortener = 1
        if res.get("used_js"):
            qr_uses_js_redirect = 1

        final = res.get("final") or q["raw_payload"]
        qr_final_urls.append(final)
        qr_url_length_max = max(qr_url_length_max, len(final))

        # Detectar mismatch entre dominio inicial y final
        try:
            d_orig  = urlparse(q["raw_payload"]).netloc.lower().split(":")[0]
            d_final = urlparse(final).netloc.lower().split(":")[0]
            if d_orig and d_final and d_orig != d_final:
                qr_domain_mismatch = 1
        except Exception:
            pass

    qr_url_entropies = [calculate_entropy(u) for u in qr_final_urls] or [0.0]
    qr_final_url_entropy_max = max(qr_url_entropies)

    # Añadir las URLs finales del QR a la lista global de URLs.
    # Esto hace que VirusTotal en predict.py las consulte automáticamente,
    # y que el modelo las cuente en url_count y demás.
    for u in qr_final_urls:
        if u and u not in urls:
            urls.append(u)

    # ── Cabeceras de autenticación (SPF, DKIM, DMARC, ARC) ──
    auth_detail, auth_summary, auth_flags = _parse_auth_headers(msg)
    spf_pass = auth_flags["spf_pass"]
    dkim_pass = auth_flags["dkim_pass"]
    dmarc_pass = auth_flags["dmarc_pass"]
    arc_pass = auth_flags["arc_pass"]
    raw_headers = _collect_raw_headers(msg)

    # ── Anomalías en cabeceras ──
    header_anomalies  = 0
    if not msg.get("Message-ID"):  header_anomalies += 1
    if not msg.get("Date"):        header_anomalies += 1
    received_headers = msg.get_all("Received") or []
    if len(received_headers) > 10: header_anomalies += 1
    if not msg.get("MIME-Version"): header_anomalies += 1

    # ── Puerto (extraer del primer Received header) ──
    port = 25
    if received_headers:
        port_match = re.search(r'port\s+(\d+)', received_headers[0])
        if port_match:
            port = int(port_match.group(1))

    # ══════════════════════════════════════════════
    #  ENTROPÍA DE SHANNON
    # ══════════════════════════════════════════════

    body_entropy    = calculate_entropy(full_text)
    subject_entropy = calculate_entropy(subject)

    url_entropies   = [calculate_entropy(u) for u in urls] if urls else [0.0]
    url_entropy_max = max(url_entropies)
    url_entropy_avg = sum(url_entropies) / len(url_entropies)

    attachment_name_entropies     = [calculate_entropy(fn) for fn in attachments] if attachments else [0.0]
    attachment_name_entropy_max   = max(attachment_name_entropies)

    attachment_content_entropy_max = 0.0
    if attachment_hashes:
        attachment_content_entropy_max = max(
            h.get("entropy", 0.0) for h in attachment_hashes
        )

    # ── Diccionario de features ──
    features = {
        # Features clásicas
        "url_length_avg":       round(url_length_avg, 2),
        "url_count":            len(urls),
        "num_special_chars":    count_special_chars(subject + " " + full_text),
        "has_attachment":       has_attachment,
        "attachment_ext_risk":  attachment_ext_risk,
        "arc_pass":             arc_pass,
        "subject_length":       len(subject),
        "body_length":          len(full_text),
        "spf_pass":             spf_pass,
        "dkim_pass":            dkim_pass,
        "dmarc_pass":           dmarc_pass,
        "urgency_keywords":     detect_urgency_keywords(subject + " " + full_text),
        "mismatched_urls":      check_mismatched_urls(body_html),
        "header_anomalies":     header_anomalies,
        "port":                 port,
        # Features de entropía
        "body_entropy":                    body_entropy,
        "subject_entropy":                 subject_entropy,
        "url_entropy_max":                 url_entropy_max,
        "url_entropy_avg":                 round(url_entropy_avg, 4),
        "attachment_name_entropy_max":     attachment_name_entropy_max,
        "attachment_content_entropy_max":  attachment_content_entropy_max,
        # ── NUEVO en v2.0: features de QR ──
        "qr_count":                   qr_count,
        "qr_url_count":               qr_url_count,
        "qr_in_inline_image":         qr_in_inline_image,
        "qr_redirect_chain_max":      qr_redirect_chain_max,
        "qr_uses_shortener":          qr_uses_shortener,
        "qr_uses_js_redirect":        qr_uses_js_redirect,
        "qr_final_url_entropy_max":   round(qr_final_url_entropy_max, 4),
        "qr_domain_mismatch":         qr_domain_mismatch,
        "qr_url_length_max":          qr_url_length_max,
    }

    # ── Contenido oculto / prompt injection (una sola pasada) ──
    hidden_analysis = None
    if _HIDDEN_TEXT_AVAILABLE:
        hidden_source = body_html
        for att in html_attachments:
            hidden_source += "\n" + att.get("content", "")
        if hidden_source.strip():
            try:
                hidden_analysis = extract_hidden_text(hidden_source)
                features.update(extract_hidden_features(hidden_analysis))
            except Exception:
                hidden_analysis = None

    # ── Anti-Clanker features (integradas al vector de entrenamiento) ──
    if _CLANKER_FEATS_AVAILABLE and body_html:
        try:
            clanker_feats = extract_clanker_features(
                body_html, hidden_result=hidden_analysis)
            features.update(clanker_feats)
        except TypeError:
            try:
                clanker_feats = extract_clanker_features(body_html)
                features.update(clanker_feats)
            except Exception:
                pass
        except Exception:
            pass

    # ── Motor ClickFix: deteccion, desofuscado e indicadores originales ──
    clickfix_analysis = None
    if _CLICKFIX_AVAILABLE:
        try:
            clickfix_analysis = analyze_clickfix(
                body_html, body_text, html_attachments)
            features.update(extract_clickfix_features(clickfix_analysis))
        except Exception:
            clickfix_analysis = None

    # Metadatos (no van al modelo, útiles para VirusTotal, Anti-Clanker y GUI)
    metadata = {
        "filename":          os.path.basename(eml_path),
        "subject":           subject,
        "from":              from_header,
        "to":                to_header,
        "urls_found":        urls,
        "attachments":       attachments,
        "attachment_hashes": attachment_hashes,
        "body_html":          body_html,
        "qr_codes_found":     qr_codes,
        "auth_results":       auth_detail,
        "auth_summary":       auth_summary,
        "raw_headers":        raw_headers,
        "clickfix":           clickfix_analysis,
        "hidden_text":        hidden_analysis,
    }

    return features, metadata


# ══════════════════════════════════════════════════
#  PROCESAMIENTO POR LOTES (genera el CSV para entrenar)
# ══════════════════════════════════════════════════

def batch_extract(input_dir, output_csv, label=None):
    """
    Procesa todos los .eml de una carpeta y genera un CSV.

    Parámetros:
        input_dir:  carpeta con archivos .eml
        output_csv: ruta donde guardar el CSV
        label:      si se proporciona (0 o 1), se añade como columna
                    0 = benigno, 1 = malicioso
    """
    eml_files = list(Path(input_dir).glob("**/*.eml"))
    print(f"Encontrados {len(eml_files)} archivos .eml")

    if not eml_files:
        print("No se encontraron archivos .eml")
        return

    all_features = []
    for i, eml_path in enumerate(eml_files):
        try:
            features, metadata = extract_features_from_eml(str(eml_path))
            if label is not None:
                features["label"] = label
            all_features.append(features)
            print(f"  [{i+1}/{len(eml_files)}] OK: {eml_path.name}")
        except Exception as e:
            print(f"  [{i+1}/{len(eml_files)}] ERROR: {eml_path.name} → {e}")

    if all_features:
        os.makedirs(os.path.dirname(output_csv) or ".", exist_ok=True)
        # Normalizar: todas las filas deben tener exactamente las mismas columnas
        all_keys = set()
        for feat in all_features:
            all_keys.update(feat.keys())
        all_keys = sorted(all_keys)
        for feat in all_features:
            for k in all_keys:
                feat.setdefault(k, 0)
        with open(output_csv, "w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=all_keys)
            writer.writeheader()
            writer.writerows(all_features)
        print(f"\nCSV generado: {output_csv} ({len(all_features)} filas, {len(all_keys)} columnas)")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Extrae features de correos .eml")
    parser.add_argument("path",     help="Ruta a un .eml o carpeta")
    parser.add_argument("--batch",  action="store_true", help="Procesar toda una carpeta")
    parser.add_argument("--output", default="data/processed/features.csv",
                        help="Ruta del CSV de salida (modo batch)")
    parser.add_argument("--label",  type=int, choices=[0, 1],
                        help="Etiqueta: 0=benigno, 1=malicioso")
    args = parser.parse_args()

    if args.batch:
        batch_extract(args.path, args.output, args.label)
    else:
        features, metadata = extract_features_from_eml(args.path)
        print("\n── FEATURES (para el modelo) ──")
        print(json.dumps(features, indent=2))
        print("\n── METADATOS (info adicional) ──")
        print(json.dumps(metadata, indent=2, default=str))
