#!/usr/bin/env python3
"""Auditor de autenticación y exposición web (curso 2, lección 2).

Comprueba, solo en tus propios servicios, qué queda abierto sin
credenciales: documentación de API, ficheros sensibles y banderas de
las cookies de sesión.

Código de salida: 0 sin hallazgos altos, 1 con alguno, 2 error de red.
"""

from __future__ import annotations

import argparse
import json
import ssl
import re
import sys
import urllib.error
import urllib.request

RUTAS = ["/", "/docs", "/openapi.json", "/.env", "/.git/config"]
SENSIBLES = {"/.env", "/.git/config"}
DOCS = {"/docs", "/openapi.json"}


def _parece_real(ruta: str, cuerpo: str) -> bool:
    """Un 200 no basta: las SPA devuelven su index para cualquier ruta."""
    if ruta == "/.env":
        if cuerpo.lstrip().lower().startswith(("<!doctype", "<html")):
            return False
        return any(re.match(r"^[A-Z_][A-Z0-9_]*=", linea)
                   for linea in cuerpo.splitlines()[:20])
    if ruta == "/.git/config":
        return "[core]" in cuerpo or "[remote" in cuerpo
    if ruta == "/openapi.json":
        return '"openapi"' in cuerpo
    if ruta == "/docs":
        return "swagger" in cuerpo.lower() or "redoc" in cuerpo.lower()
    return True


def evaluar(estados: dict, cookies: list[str], es_https: bool = False,
            cuerpos: dict | None = None) -> list[dict]:
    cuerpos = cuerpos or {}
    hallazgos = []
    for ruta, estado in estados.items():
        if estado == 200 and ruta in cuerpos and not _parece_real(ruta, cuerpos[ruta]):
            continue  # falso positivo: era el index de la SPA
        if estado == 200 and ruta in SENSIBLES:
            hallazgos.append({"gravedad": "critica", "ruta": ruta,
                              "detalle": "fichero sensible accesible sin credenciales"})
        elif estado == 200 and ruta in DOCS:
            hallazgos.append({"gravedad": "media", "ruta": ruta,
                              "detalle": "documentación de API abierta: mapa para un atacante"})
    for cookie in cookies:
        nombre = cookie.split("=", 1)[0]
        baja = cookie.lower()
        if "httponly" not in baja:
            hallazgos.append({"gravedad": "media", "ruta": nombre,
                              "detalle": "cookie sin HttpOnly: legible desde JavaScript"})
        if "samesite" not in baja:
            hallazgos.append({"gravedad": "baja", "ruta": nombre,
                              "detalle": "cookie sin SameSite: riesgo CSRF"})
        if es_https and "secure" not in baja:
            hallazgos.append({"gravedad": "media", "ruta": nombre,
                              "detalle": "cookie sin Secure en HTTPS"})
    orden = {"critica": 0, "alta": 1, "media": 2, "baja": 3}
    hallazgos.sort(key=lambda h: orden[h["gravedad"]])
    return hallazgos


def sondear(base: str, inseguro: bool = False) -> tuple[dict, list[str], dict]:
    contexto = ssl._create_unverified_context() if inseguro else None
    estados, cookies, cuerpos = {}, [], {}
    for ruta in RUTAS:
        peticion = urllib.request.Request(base.rstrip("/") + ruta, method="GET")
        try:
            with urllib.request.urlopen(peticion, timeout=10, context=contexto) as r:
                estados[ruta] = r.status
                cuerpos[ruta] = r.read(4096).decode("utf-8", "ignore")
                if ruta == "/":
                    cookies = r.headers.get_all("Set-Cookie") or []
        except urllib.error.HTTPError as e:
            estados[ruta] = e.code
            if ruta == "/":
                cookies = e.headers.get_all("Set-Cookie") or []
    return estados, cookies, cuerpos


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audita qué expone un servicio web propio sin credenciales.")
    parser.add_argument("url", help="URL base, p. ej. http://127.0.0.1:8000")
    parser.add_argument("--inseguro", action="store_true",
                        help="Aceptar certificado autofirmado (LAN)")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        estados, cookies, cuerpos = sondear(args.url, inseguro=args.inseguro)
    except (urllib.error.URLError, OSError) as e:
        print(f"Error al conectar con {args.url}: {e}", file=sys.stderr)
        return 2
    hallazgos = evaluar(estados, cookies, es_https=args.url.startswith("https://"), cuerpos=cuerpos)
    if args.json:
        print(json.dumps({"url": args.url, "estados": estados,
                          "hallazgos": hallazgos}, indent=2, ensure_ascii=False))
    else:
        print(args.url, " ".join(f"{r}:{c}" for r, c in estados.items()))
        for h in hallazgos:
            print(f"  [{h['gravedad']}] {h['ruta']}: {h['detalle']}")
        if not hallazgos:
            print("  Sin hallazgos: nada sensible abierto.")
    return 1 if any(h["gravedad"] in ("critica", "alta") for h in hallazgos) else 0


if __name__ == "__main__":
    sys.exit(main())
