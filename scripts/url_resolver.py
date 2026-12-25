#!/usr/bin/env python3
"""
url_resolver.py — Resuelve una URL siguiendo TODA la cadena de redirecciones.

3 niveles de detección:
  1. HTTP redirects (301/302/303/307/308) — con `requests`
  2. Meta refresh (<meta http-equiv="refresh" content="0;url=...">) — BeautifulSoup
  3. JavaScript redirects (location.href, window.location, etc.) — Playwright

Uso:
    from url_resolver import resolve_url
    info = resolve_url("https://bit.ly/3xyZ")
    # {
    #   "original": "https://bit.ly/3xyZ",
    #   "final":    "https://login-microsoft.evil.tk/",
    #   "chain":    ["https://bit.ly/3xyZ", "https://t.co/abc", "https://login-microsoft.evil.tk/"],
    #   "hop_count": 2,
    #   "used_meta_refresh": False,
    #   "used_js": True,
    #   "error": None
    # }
"""

import re
import ipaddress
import socket
import logging
import threading
import queue
import concurrent.futures
import time
import os
import json
from urllib.parse import urlparse, urljoin
from typing import Dict, List, Optional

log = logging.getLogger(__name__)

try:
    import requests
    _REQUESTS_OK = True
except ImportError:
    _REQUESTS_OK = False

try:
    from bs4 import BeautifulSoup
    _BS4_OK = True
except ImportError:
    _BS4_OK = False

try:
    from playwright.sync_api import sync_playwright, TimeoutError as PWTimeout
    _PLAYWRIGHT_OK = True
except ImportError:
    _PLAYWRIGHT_OK = False
    log.info("Playwright no disponible — JS redirects no se detectarán")


# Configuración
HTTP_TIMEOUT = 10              # segundos por petición HTTP
JS_TIMEOUT = 15_000            # ms para Playwright (15 s)
MAX_HOPS = 15                  # nº máximo de redirecciones a seguir
USER_AGENT = "Mozilla/5.0 (compatible; EmailDetector/2.0; +security-scan)"

# Lista de acortadores conocidos (para feature qr_uses_shortener)
SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "adf.ly", "shorte.st", "rebrand.ly", "cutt.ly", "rb.gy", "shorturl.at",
    "tiny.cc", "lnkd.in", "fb.me", "dlvr.it", "trib.al", "qr.ae", "v.gd",
    "x.gd", "soo.gd", "s.id", "linktr.ee",
}

# -- Cache de resolucion de URLs (reduce trabajo repetido en campanas) --
_URL_CACHE = {}
_URL_CACHE_LOCK = threading.Lock()
_URL_CACHE_TTL_SECONDS = int(os.getenv("URL_RESOLVE_CACHE_TTL_SECONDS", "900") or 900)
_URL_CACHE_MAX = int(os.getenv("URL_RESOLVE_CACHE_MAX", "1024") or 1024)
_URL_CACHE_NEGATIVE_TTL_SECONDS = int(os.getenv("URL_RESOLVE_CACHE_NEG_TTL_SECONDS", "120") or 120)

_DNS_CACHE = {}
_DNS_CACHE_LOCK = threading.Lock()
_DNS_CACHE_TTL_SECONDS = int(os.getenv("URL_DNS_CACHE_TTL_SECONDS", "300") or 300)


def _url_cache_get(url, use_js):
    key = (url, bool(use_js))
    now = time.time()
    with _URL_CACHE_LOCK:
        item = _URL_CACHE.get(key)
        if not item:
            return None
        if now > item["exp"]:
            _URL_CACHE.pop(key, None)
            return None
        return json.loads(json.dumps(item["value"]))


def _url_cache_set(url, use_js, value):
    if not isinstance(value, dict):
        return
    err = value.get("error")
    # Cachear errores transitorios por poco tiempo
    if err:
        err_s = str(err)
        transient = any(x in err_s.lower() for x in ("timeout", "temporar", "connection", "dns", "playwright"))
        ttl = _URL_CACHE_NEGATIVE_TTL_SECONDS if transient else _URL_CACHE_TTL_SECONDS
    else:
        ttl = _URL_CACHE_TTL_SECONDS
    key = (url, bool(use_js))
    with _URL_CACHE_LOCK:
        if len(_URL_CACHE) >= _URL_CACHE_MAX:
            # purga simple: entradas expiradas y luego las mas antiguas
            now = time.time()
            expired = [k for k, v in _URL_CACHE.items() if now > v["exp"]]
            for k in expired:
                _URL_CACHE.pop(k, None)
            if len(_URL_CACHE) >= _URL_CACHE_MAX:
                # eliminar una entrada arbitraria (suficiente para este uso)
                try:
                    _URL_CACHE.pop(next(iter(_URL_CACHE)))
                except StopIteration:
                    pass
        _URL_CACHE[key] = {"exp": time.time() + max(1, ttl), "value": json.loads(json.dumps(value))}


def is_shortener(url: str) -> bool:
    """True si el dominio de la URL es un acortador conocido."""
    try:
        host = urlparse(url).netloc.lower()
        # Quitar puerto si lo hay
        host = host.split(":")[0]
        return host in SHORTENER_DOMAINS
    except Exception:
        return False


def _resolve_host_ip(host: str) -> str:
    """Resuelve hostname a IP con cache corta para evitar DNS repetido."""
    now = time.time()
    with _DNS_CACHE_LOCK:
        item = _DNS_CACHE.get(host)
        if item and now <= item["exp"]:
            return item["ip"]
    ip = socket.gethostbyname(host)
    with _DNS_CACHE_LOCK:
        _DNS_CACHE[host] = {"exp": now + max(30, _DNS_CACHE_TTL_SECONDS), "ip": ip}
        if len(_DNS_CACHE) > 2048:
            for k in [k for k, v in _DNS_CACHE.items() if now > v["exp"]]:
                _DNS_CACHE.pop(k, None)
            while len(_DNS_CACHE) > 2048:
                try:
                    _DNS_CACHE.pop(next(iter(_DNS_CACHE)))
                except StopIteration:
                    break
    return ip


def _is_safe_url(url: str) -> bool:
    """
    Proteccion SSRF: bloquea URLs con IPs privadas, loopback,
    link-local, reservadas o multicast.
    """
    try:
        parsed = urlparse(url)
        host = parsed.hostname
        if not host:
            return False
        # Resolver hostname a IP (con cache)
        ip = ipaddress.ip_address(_resolve_host_ip(host))
        return not (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_reserved
            or ip.is_multicast
        )
    except Exception:
        # Si no podemos resolver, consideramos inseguro
        return False
        # Resolver hostname a IP
        ip = ipaddress.ip_address(socket.gethostbyname(host))
        return not (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_reserved
            or ip.is_multicast
        )
    except Exception:
        # Si no podemos resolver, consideramos inseguro
        return False


def _http_follow(url: str) -> Dict:
    """
    Sigue redirecciones HTTP estándar.
    Devuelve el último response y la cadena.
    """
    chain = [url]
    if not _REQUESTS_OK:
        return {"chain": chain, "final": url, "html": None, "error": "requests no disponible"}

    if not _is_safe_url(url):
        return {"chain": chain, "final": url, "html": None, "error": "SSRF: URL con IP privada o loopback bloqueada"}

    try:
        # allow_redirects=True hace que requests siga 3xx automáticamente.
        # En `response.history` quedan todas las respuestas intermedias.
        resp = requests.get(
            url,
            allow_redirects=True,
            timeout=HTTP_TIMEOUT,
            headers={"User-Agent": USER_AGENT},
            # Importante: NO verificamos contenido descargado, solo cabeceras y HTML inicial
            stream=True,
        )
        for h in resp.history:
            chain.append(h.url)
        if resp.url not in chain:
            chain.append(resp.url)

        # Solo leer HTML si el content-type es texto y el tamaño es razonable
        content_type = resp.headers.get("Content-Type", "").lower()
        html = None
        if "html" in content_type:
            # Limitamos a 256 KB para evitar descargar payloads enormes
            html = resp.raw.read(256 * 1024, decode_content=True)
            try:
                html = html.decode(resp.encoding or "utf-8", errors="replace")
            except Exception:
                html = None
        resp.close()

        return {"chain": chain, "final": resp.url, "html": html, "error": None}
    except requests.exceptions.SSLError as e:
        return {"chain": chain, "final": chain[-1], "html": None, "error": f"SSL: {e}"}
    except requests.exceptions.Timeout:
        return {"chain": chain, "final": chain[-1], "html": None, "error": "timeout"}
    except requests.exceptions.RequestException as e:
        return {"chain": chain, "final": chain[-1], "html": None, "error": str(e)[:200]}


def _detect_meta_refresh(html: str, base_url: str) -> Optional[str]:
    """
    Busca <meta http-equiv="refresh" content="N; url=DESTINO">.
    Devuelve la URL destino o None.
    """
    if not html:
        return None
    try:
        # Solo inspeccionamos el inicio del documento: el meta refresh va en <head>.
        snippet = html[:65536]
        for tag_match in re.finditer(r"<meta\b([^>]+)>", snippet, re.IGNORECASE):
            attrs = tag_match.group(1) or ""
            if not re.search(r"http-equiv\s*=\s*['\"]?\s*refresh\s*['\"]?", attrs, re.IGNORECASE):
                continue
            content_match = re.search(r"""content\s*=\s*['"]([^'"]+)['"]""", attrs, re.IGNORECASE)
            if not content_match:
                content_match = re.search(r"""content\s*=\s*([^\s>]+)""", attrs, re.IGNORECASE)
            if not content_match:
                continue
            content = content_match.group(1)
            url_match = re.search(r"""url\s*=\s*['"]?([^'"\s;>]+)""", content, re.IGNORECASE)
            if url_match:
                target = url_match.group(1).strip()
                return urljoin(base_url, target)
    except Exception as e:
        log.debug("meta-refresh parse falló: %s", e)
    return None


_PW_LOCK = threading.Lock()
_PW_WORKER = None
_PW_WORKER_FAILED_UNTIL = 0.0


class _PlaywrightWorker:
    """Worker persistente: un hilo/loop Playwright para reutilizar Chromium."""

    def __init__(self):
        self._q = queue.Queue()
        self._ready = threading.Event()
        self._start_error = None
        self._thread = threading.Thread(target=self._run, daemon=True, name="qr-playwright")
        self._thread.start()
        self._ready.wait(timeout=30)
        if not self._ready.is_set() and self._start_error is None:
            self._start_error = TimeoutError("timeout iniciando Playwright")

    def _run(self):
        playwright = None
        browser = None
        try:
            from playwright.sync_api import sync_playwright
            playwright = sync_playwright().start()
            browser = playwright.chromium.launch(headless=True)
            self._playwright = playwright
            self._browser = browser
        except Exception as e:
            self._start_error = e
            self._ready.set()
            while True:
                try:
                    item = self._q.get_nowait()
                except Exception:
                    break
                if item is None:
                    continue
                _, fut = item
                if not fut.done():
                    fut.set_exception(RuntimeError(f"playwright no disponible: {e}"))
            return

        self._ready.set()
        while True:
            item = self._q.get()
            if item is None:
                break
            url, fut = item
            if fut.done():
                continue
            try:
                result = self._resolve_with_browser(url)
                if not fut.done():
                    fut.set_result(result)
            except Exception as e:
                # Intentar reiniciar navegador una vez para la siguiente peticion
                try:
                    try:
                        self._browser.close()
                    except Exception:
                        pass
                    self._browser = self._playwright.chromium.launch(headless=True)
                except Exception:
                    pass
                if not fut.done():
                    fut.set_exception(e)

        try:
            if getattr(self, "_browser", None):
                self._browser.close()
        except Exception:
            pass
        try:
            if getattr(self, "_playwright", None):
                self._playwright.stop()
        except Exception:
            pass

    def resolve(self, url):
        if self._start_error:
            raise RuntimeError(f"playwright no disponible: {self._start_error}")
        fut = concurrent.futures.Future()
        self._q.put((url, fut))
        return fut.result(timeout=(JS_TIMEOUT / 1000) + 15)

    def _resolve_with_browser(self, url):
        chain = [url]
        final = url
        context = self._browser.new_context(
            user_agent=USER_AGENT,
            accept_downloads=False,
        )
        page = context.new_page()

        def on_frame_navigated(frame):
            if frame == page.main_frame:
                new_url = frame.url
                if new_url and new_url != chain[-1]:
                    chain.append(new_url)

        page.on("framenavigated", on_frame_navigated)
        try:
            try:
                page.goto(url, timeout=JS_TIMEOUT, wait_until="networkidle")
            except Exception as e:
                # Timeout/navegacion parcial: conservamos la URL alcanzada.
                if "Timeout" not in type(e).__name__:
                    log.debug("Playwright goto error para %s: %s", url, e)
            final = page.url
            if final not in chain:
                chain.append(final)
        finally:
            try:
                context.close()
            except Exception:
                pass
        return {"chain": chain, "final": final, "error": None}


def _get_playwright_worker():
    global _PW_WORKER, _PW_WORKER_FAILED_UNTIL
    with _PW_LOCK:
        now = time.time()
        if _PW_WORKER is not None:
            if _PW_WORKER._start_error and now < _PW_WORKER_FAILED_UNTIL:
                return _PW_WORKER
            if _PW_WORKER._start_error and now >= _PW_WORKER_FAILED_UNTIL:
                _PW_WORKER = None
            else:
                return _PW_WORKER
        worker = _PlaywrightWorker()
        _PW_WORKER = worker
        if worker._start_error:
            _PW_WORKER_FAILED_UNTIL = now + 60
        return _PW_WORKER


def _resolve_with_js(url: str) -> Dict:
    """
    Usa Playwright para ejecutar JavaScript y capturar la URL final real.
    Reutiliza un navegador persistente por proceso (worker dedicado).
    """
    if not _PLAYWRIGHT_OK:
        return {"chain": [url], "final": url, "error": "playwright no disponible"}

    if not _is_safe_url(url):
        return {"chain": [url], "final": url, "error": "SSRF: URL con IP privada o loopback bloqueada"}

    try:
        worker = _get_playwright_worker()
        result = worker.resolve(url)
        # Revalidar SSRF de la URL final (defensa en profundidad)
        final = result.get("final") or url
        if final and not _is_safe_url(final):
            return {"chain": result.get("chain") or [url], "final": url, "error": "SSRF: URL final bloqueada"}
        return result
    except Exception as e:
        error = f"playwright: {str(e)[:200]}"
        log.debug("Playwright falló para %s: %s", url, e)
        return {"chain": [url], "final": url, "error": error}


def resolve_url(url: str, use_js: bool = True) -> Dict:
    """
    Resuelve una URL siguiendo redirecciones HTTP, meta-refresh y JS.

    Parametros:
        url:    URL a resolver
        use_js: si False, omite el paso de Playwright (mas rapido)

    Devuelve dict con:
        - original:          URL inicial
        - final:             URL final tras todas las redirecciones
        - chain:             lista ordenada de URLs visitadas
        - hop_count:         len(chain) - 1
        - used_meta_refresh: True si hubo redireccion por <meta refresh>
        - used_js:           True si hubo redireccion por JS (solo si use_js=True)
        - is_shortener:      True si la URL inicial es un acortador conocido
        - error:             None o mensaje de error
    """
    if not url or not url.startswith(("http://", "https://")):
        return {
            "original": url, "final": url, "chain": [url],
            "hop_count": 0, "used_meta_refresh": False, "used_js": False,
            "is_shortener": False, "error": "URL inválida",
        }

    cached = _url_cache_get(url, use_js)
    if cached is not None:
        return cached

    full_chain = [url]
    used_meta = False
    used_js = False
    error = None

    # ── PASO 1: HTTP redirects ───────────────────────────────
    http_result = _http_follow(url)
    for u in http_result["chain"]:
        if u not in full_chain:
            full_chain.append(u)
    current = http_result["final"]
    error = http_result["error"]

    # ── PASO 2: Meta-refresh ─────────────────────────────────
    # Hasta MAX_HOPS para evitar bucles
    html = http_result.get("html")
    hops = 0
    while html and hops < MAX_HOPS:
        meta_target = _detect_meta_refresh(html, current)
        if not meta_target or meta_target == current:
            break
        used_meta = True
        full_chain.append(meta_target)
        # Seguimos esa nueva URL con HTTP otra vez
        sub = _http_follow(meta_target)
        for u in sub["chain"]:
            if u not in full_chain:
                full_chain.append(u)
        current = sub["final"]
        html = sub.get("html")
        hops += 1

    # ── PASO 3: JavaScript redirects (solo si pidió use_js) ──
    # Optimización: solo ejecutamos Playwright si la URL aún no parece final.
    # Heurística: si el dominio actual es un shortener, hay que profundizar.
    if use_js and _PLAYWRIGHT_OK and (is_shortener(current) or hops == 0):
        # Probamos JS sobre la URL actual
        js_result = _resolve_with_js(current)
        if js_result.get("final") and js_result["final"] != current:
            used_js = True
            for u in js_result["chain"]:
                if u not in full_chain:
                    full_chain.append(u)
            current = js_result["final"]

    # Truncar cadena por seguridad
    if len(full_chain) > MAX_HOPS:
        full_chain = full_chain[:MAX_HOPS] + ["...(truncated)"]

    result = {
        "original": url,
        "final": current,
        "chain": full_chain,
        "hop_count": max(0, len(full_chain) - 1),
        "used_meta_refresh": used_meta,
        "used_js": used_js,
        "is_shortener": is_shortener(url),
        "error": error,
    }
    _url_cache_set(url, use_js, result)
    return result


if __name__ == "__main__":
    import sys, json
    if len(sys.argv) < 2:
        print("Uso: python url_resolver.py <url> [--no-js]")
        sys.exit(1)
    use_js = "--no-js" not in sys.argv
    info = resolve_url(sys.argv[1], use_js=use_js)
    print(json.dumps(info, indent=2, ensure_ascii=False))
