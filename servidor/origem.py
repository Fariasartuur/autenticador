"""Origem observada pelo servidor; geolocalizacao e estimativa, nunca prova de identidade."""
import ipaddress
import json
import os
import time
import threading
from urllib.request import Request, urlopen

_cache = {}
_lock = threading.Lock()

def normalizar_ip(value):
    try:
        ip = ipaddress.ip_address(value)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        return str(ip)
    except ValueError:
        return "desconhecido"

def consultar_publico(ip):
    # Host fixo, IP normalizado, TLS verificado e resposta limitada.
    req = Request(f"https://ipwho.is/{ip}?fields=success,city,region,country,connection.isp", headers={"User-Agent":"Autenticador-IoT/2"})
    with urlopen(req, timeout=2) as response:
        body = response.read(16385)
    if len(body) > 16384:
        raise ValueError("resposta muito grande")
    data = json.loads(body)
    if data.get("success") is not True:
        raise ValueError("localizacao indisponivel")
    return {
        "localizacao": ", ".join(str(data.get(k) or "")[:60] for k in ("city","region","country") if data.get(k)) or "Indisponivel",
        "provedor": str((data.get("connection") or {}).get("isp") or "")[:100],
        "fonte": "ipwho.is (aproximada)",
    }

def localizar(ip):
    if ip == "desconhecido":
        return dict(localizacao="Origem indisponivel", provedor="", fonte="indisponivel")
    address = ipaddress.ip_address(ip)
    if not address.is_global:
        return dict(localizacao="Rede local / IP nao publico", provedor="", fonte="rede local")
    if os.getenv("GEOIP_ENABLED", "1") != "1":
        return dict(localizacao="Consulta desativada", provedor="", fonte="desativada")
    now = time.monotonic()
    with _lock:
        cached = _cache.get(ip)
        if cached and cached[0] > now:
            return dict(cached[1])
    try:
        result = consultar_publico(ip)
        ttl = 86400
    except Exception:
        result = dict(localizacao="Localizacao indisponivel", provedor="", fonte="indisponivel")
        ttl = 60
    with _lock:
        if len(_cache) >= 256:
            _cache.pop(next(iter(_cache)))
        _cache[ip] = (now+ttl, result)
    return dict(result)
