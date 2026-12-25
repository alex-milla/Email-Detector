#!/usr/bin/env python3
"""
virustotal.py — Consulta hashes de archivos y URLs en VirusTotal.
Respeta los límites de la API gratuita (4 peticiones/minuto).

Uso:
    from virustotal import check_hash, check_url, check_email_artifacts
"""

import os
import sys
import time
import json
import hashlib
import threading
import requests
from datetime import datetime
from dotenv import load_dotenv

# Cargar configuración
load_dotenv(os.path.join(os.path.dirname(__file__), "..", "config", ".env"))

API_KEY  = os.getenv("VIRUSTOTAL_API_KEY")
BASE_URL = "https://www.virustotal.com/api/v3"

# Cache local en memoria para hashes/URLs (evita consultas repetidas en lotes)
_VT_CACHE = {}
_VT_CACHE_LOCK = threading.Lock()
_VT_CACHE_TTL_SECONDS = int(os.getenv("VT_CACHE_TTL_SECONDS", "1800") or 1800)
_VT_MAX_WORKERS = max(1, int(os.getenv("VT_MAX_WORKERS", "3") or 3))


def _vt_cache_get(key):
    now = time.time()
    with _VT_CACHE_LOCK:
        item = _VT_CACHE.get(key)
        if not item:
            return None
        if (now - item.get("ts", 0)) > _VT_CACHE_TTL_SECONDS:
            _VT_CACHE.pop(key, None)
            return None
        return json.loads(json.dumps(item["value"]))


def _vt_cache_set(key, value):
    if value is None:
        return
    # No cachear errores transitorios de red/rate-limit
    if isinstance(value, dict) and value.get("error"):
        err = str(value.get("error", ""))
        transient = ("429" in err or "Timeout" in err or "conexi" in err.lower()
                     or "limit" in err.lower() or "límite" in err.lower())
        if transient:
            return
    with _VT_CACHE_LOCK:
        _VT_CACHE[key] = {"ts": time.time(), "value": json.loads(json.dumps(value))}


# -- Control de velocidad (rate limiter) --
# La API gratuita permite 4 peticiones por minuto.
# Dejamos 16 segundos entre peticiones para estar seguros.
RATE_LIMIT_SECONDS = float(os.getenv("VT_RATE_LIMIT_SECONDS", "16") or 16)
_last_request_time = 0.0
_RATE_LIMIT_LOCK = threading.Lock()


def _wait_for_rate_limit():
    """Espera el tiempo necesario para no superar el l�mite de la API."""
    global _last_request_time
    if RATE_LIMIT_SECONDS <= 0:
        return
    with _RATE_LIMIT_LOCK:
        elapsed = time.time() - _last_request_time
        if elapsed < RATE_LIMIT_SECONDS:
            wait_time = RATE_LIMIT_SECONDS - elapsed
            print(f"    [VT] Esperando {wait_time:.0f}s (l�mite API gratuita)...")
            time.sleep(wait_time)
        _last_request_time = time.time()


def _make_request(endpoint, method="GET", data=None):
    """Hace una petición a la API de VirusTotal."""
    if not API_KEY:
        return {"error": "No hay API Key configurada en config/.env"}

    _wait_for_rate_limit()

    headers = {"x-apikey": API_KEY}
    url     = f"{BASE_URL}/{endpoint}"

    try:
        if method == "GET":
            response = requests.get(url, headers=headers, timeout=30)
        elif method == "POST":
            response = requests.post(url, headers=headers, data=data, timeout=30)
        else:
            return {"error": f"Método HTTP no soportado: {method}"}

        if response.status_code == 200:
            return response.json()
        elif response.status_code == 404:
            return {"not_found": True, "message": "No encontrado en VirusTotal"}
        elif response.status_code == 429:
            return {"error": "Límite de API superado. Espera unos minutos."}
        else:
            return {"error": f"HTTP {response.status_code}: {response.text[:200]}"}

    except requests.exceptions.Timeout:
        return {"error": "Timeout: VirusTotal no respondió a tiempo"}
    except requests.exceptions.RequestException as e:
        return {"error": f"Error de conexión: {str(e)}"}


def check_hash(file_hash):
    """
    Busca un hash (MD5, SHA1 o SHA256) de archivo en VirusTotal.

    Devuelve:
        Diccionario con:
        - found:      True/False
        - malicious:  n. de antivirus que lo detectan como malware
        - total:      n. total de antivirus que lo analizaron
        - score:      porcentaje de deteccion (0-100)
        - detections: nombre de la amenaza segun los principales AV
    """
    cache_key = ("hash", str(file_hash).lower())
    cached = _vt_cache_get(cache_key)
    if cached is not None:
        return cached

    print(f"    [VT] Consultando hash: {file_hash[:16]}...")
    result = _make_request(f"files/{file_hash}")

    if "error" in result:
        _vt_result = {"found": False, "error": result["error"]}
        _vt_cache_set(cache_key, _vt_result)
        return _vt_result

    if "not_found" in result:
        _vt_result = {
            "found":   False,
            "hash":    file_hash,
            "message": "Archivo no conocido por VirusTotal"
        }
        _vt_cache_set(cache_key, _vt_result)
        return _vt_result

    stats     = result.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
    malicious = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    total     = sum(stats.values())

    # Detecciones de los principales antivirus
    analysis = result.get("data", {}).get("attributes", {}).get("last_analysis_results", {})
    detections   = {}
    important_avs = [
        "Microsoft", "Kaspersky", "ESET-NOD32", "BitDefender",
        "Avast", "Symantec", "McAfee", "CrowdStrike"
    ]
    for av_name in important_avs:
        if av_name in analysis:
            av_result = analysis[av_name]
            if av_result.get("category") == "malicious":
                detections[av_name] = av_result.get("result", "Detectado")

    _vt_result = {
        "found":      True,
        "hash":       file_hash,
        "malicious":  malicious,
        "suspicious": suspicious,
        "total":      total,
        "score":      round((malicious / total) * 100, 1) if total > 0 else 0,
        "detections": detections,
    }
    _vt_cache_set(cache_key, _vt_result)
    return _vt_result


def check_url(url_to_check):
    """
    Comprueba si una URL esta catalogada como maliciosa en VirusTotal.

    Devuelve:
        Diccionario con found, malicious, suspicious, total, score.
    """
    import base64

    cache_key = ("url", str(url_to_check))
    cached = _vt_cache_get(cache_key)
    if cached is not None:
        return cached

    print(f"    [VT] Consultando URL: {url_to_check[:60]}...")

    # VirusTotal requiere la URL codificada en base64 (sin padding)
    url_id = base64.urlsafe_b64encode(
        url_to_check.encode()
    ).decode().rstrip("=")

    result = _make_request(f"urls/{url_id}")

    if "error" in result:
        _vt_result = {"found": False, "url": url_to_check, "error": result["error"]}
        _vt_cache_set(cache_key, _vt_result)
        return _vt_result

    if "not_found" in result:
        _vt_result = {
            "found":   False,
            "url":     url_to_check,
            "message": "URL no conocida por VirusTotal"
        }
        _vt_cache_set(cache_key, _vt_result)
        return _vt_result

    stats     = result.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
    malicious = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    total     = sum(stats.values())

    _vt_result = {
        "found":      True,
        "url":        url_to_check,
        "malicious":  malicious,
        "suspicious": suspicious,
        "total":      total,
        "score":      round((malicious / total) * 100, 1) if total > 0 else 0,
    }
    _vt_cache_set(cache_key, _vt_result)
    return _vt_result


def check_email_artifacts(attachment_hashes, urls, max_checks=10):
    """
    Comprueba todos los elementos de un correo en VirusTotal.
    Respeta los limites de la API procesando con concurrencia acotada.

    Parametros:
        attachment_hashes: lista de dicts con 'sha256' y 'filename'
        urls:              lista de URLs encontradas en el correo
        max_checks:        maximo total de consultas a hacer

    Devuelve:
        Diccionario con resultados para archivos y URLs, mas un resumen.
    """
    from concurrent.futures import ThreadPoolExecutor, as_completed

    results = {
        "files": [],
        "urls":  [],
        "summary": {
            "total_checked":      0,
            "malicious_files":    0,
            "malicious_urls":     0,
            "api_key_configured": bool(API_KEY),
        }
    }

    if not API_KEY:
        results["summary"]["error"] = "API Key no configurada"
        return results

    tasks = []
    for att in (attachment_hashes or []):
        if len(tasks) >= max_checks:
            break
        sha256 = (att or {}).get("sha256")
        if sha256:
            tasks.append(("file", sha256, att.get("filename", "desconocido")))

    max_urls = min(5, max(0, max_checks - len(tasks)))
    for url in (urls or [])[:max_urls]:
        if len(tasks) >= max_checks:
            break
        if url:
            tasks.append(("url", url, None))

    def _run_task(task):
        kind, value, filename = task
        if kind == "file":
            res = check_hash(value)
            res["filename"] = filename
            return ("file", res)
        res = check_url(value)
        return ("url", res)

    if not tasks:
        results["summary"]["timestamp"] = datetime.now().isoformat()
        return results

    workers = min(_VT_MAX_WORKERS, len(tasks))
    # Con rate limit activo por defecto, los hilos se serializan en el lock;
    # mantenemos la interfaz concurrente para cuando el limite sea menor.
    if workers <= 1:
        completed = [_run_task(t) for t in tasks]
    else:
        with ThreadPoolExecutor(max_workers=workers) as ex:
            futures = [ex.submit(_run_task, t) for t in tasks]
            completed = []
            for fut, task in zip(futures, tasks):
                try:
                    completed.append(fut.result())
                except Exception as e:
                    kind = task[0]
                    if kind == "file":
                        completed.append(("file", {"found": False, "hash": task[1], "filename": task[2], "error": str(e)}))
                    else:
                        completed.append(("url", {"found": False, "url": task[1], "error": str(e)}))

    # Preservar orden estable: primero archivos, luego URLs (como antes)
    file_results = [r for kind, r in completed if kind == "file"]
    url_results = [r for kind, r in completed if kind == "url"]
    results["files"] = file_results
    results["urls"] = url_results
    results["summary"]["malicious_files"] = sum(1 for r in file_results if r.get("malicious", 0) > 0)
    results["summary"]["malicious_urls"] = sum(1 for r in url_results if r.get("malicious", 0) > 0)
    results["summary"]["total_checked"] = len(file_results) + len(url_results)
    results["summary"]["timestamp"] = datetime.now().isoformat()
    return results

if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("Uso:")
        print("  python virustotal.py hash <sha256>")
        print("  python virustotal.py url  <url>")
        sys.exit(1)

    mode  = sys.argv[1]
    value = sys.argv[2]

    if mode == "hash":
        result = check_hash(value)
    elif mode == "url":
        result = check_url(value)
    else:
        print(f"Modo desconocido: {mode}")
        sys.exit(1)

    print(json.dumps(result, indent=2, ensure_ascii=False))
