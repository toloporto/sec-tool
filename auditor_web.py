#!/usr/bin/env python3
"""Auditor de cabeceras de seguridad HTTP (curso 2, lección 1).

Puntúa de 0 a 100 la respuesta de un servicio web según las cabeceras
que el navegador obedece. Pensado para tus propios servicios: solo
hace una petición HEAD (o GET si HEAD no se acepta).

Código de salida: 0 sin hallazgos altos, 1 con alguno, 2 error de red.
"""

from __future__ import annotations

import argparse
import json
import ssl
import sys
import urllib.error
import urllib.request

# cabecera -> (gravedad, puntos, recomendación)
REGLAS = {
    "content-security-policy": (
        "alta", 25,
        "Añade Content-Security-Policy para limitar qué puede cargar la página."),
    "x-content-type-options": (
        "media", 15,
        "Añade X-Content-Type-Options: nosniff."),
    "x-frame-options": (
        "media", 15,
        "Añade X-Frame-Options: DENY o frame-ancestors en la CSP."),
    "referrer-policy": (
        "baja", 10,
        "Añade Referrer-Policy: no-referrer o same-origin."),
    "permissions-policy": (
        "baja", 10,
        "Añade Permissions-Policy para apagar cámara, micro y geolocalización."),
    "strict-transport-security": (
        "media", 15,
        "Con HTTPS, añade Strict-Transport-Security (HSTS)."),
    "cache-control": (
        "baja", 10,
        "Define Cache-Control para que nada sensible quede en caché."),
}


def auditar_cabeceras(cabeceras: dict, es_https: bool = False) -> dict:
    """Puntúa un dict de cabeceras (claves en minúsculas)."""
    hallazgos = []
    puntuacion = 100
    for nombre, (gravedad, puntos, recomendacion) in REGLAS.items():
        if nombre == "strict-transport-security" and not es_https:
            continue  # HSTS solo tiene sentido con HTTPS
        if nombre == "x-frame-options" and \
                "frame-ancestors" in cabeceras.get("content-security-policy", ""):
            continue
        if nombre not in cabeceras:
            puntuacion -= puntos
            hallazgos.append({"cabecera": nombre, "gravedad": gravedad,
                              "recomendacion": recomendacion})
    servidor = cabeceras.get("server", "")
    if any(c.isdigit() for c in servidor):
        puntuacion -= 5
        hallazgos.append({"cabecera": "server", "gravedad": "baja",
                          "recomendacion": f"Server revela versión ({servidor}); ocúltala."})
    orden = {"alta": 0, "media": 1, "baja": 2}
    hallazgos.sort(key=lambda h: orden[h["gravedad"]])
    return {"puntuacion": max(puntuacion, 0), "hallazgos": hallazgos}


def obtener_cabeceras(url: str, inseguro: bool = False) -> tuple[int, dict]:
    contexto = ssl._create_unverified_context() if inseguro else None
    for metodo in ("HEAD", "GET"):
        peticion = urllib.request.Request(url, method=metodo)
        try:
            with urllib.request.urlopen(peticion, timeout=10, context=contexto) as r:
                return r.status, {k.lower(): v for k, v in r.headers.items()}
        except urllib.error.HTTPError as e:
            if metodo == "HEAD" and e.code in (405, 501):
                continue
            return e.code, {k.lower(): v for k, v in e.headers.items()}
    raise RuntimeError("sin respuesta")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audita las cabeceras de seguridad de un servicio web propio.")
    parser.add_argument("url", help="URL a auditar, p. ej. http://127.0.0.1:3000")
    parser.add_argument("--inseguro", action="store_true",
                        help="Aceptar certificado autofirmado (LAN)")
    parser.add_argument("--json", action="store_true", help="Salida JSON")
    args = parser.parse_args(argv)

    try:
        estado, cabeceras = obtener_cabeceras(args.url, inseguro=args.inseguro)
    except (urllib.error.URLError, OSError, RuntimeError) as e:
        print(f"Error al conectar con {args.url}: {e}", file=sys.stderr)
        return 2

    resultado = auditar_cabeceras(cabeceras, es_https=args.url.startswith("https://"))
    resultado = {"url": args.url, "estado_http": estado, **resultado}
    if args.json:
        print(json.dumps(resultado, indent=2, ensure_ascii=False))
    else:
        print(f"{args.url} -> HTTP {estado}, puntuación {resultado['puntuacion']}/100")
        for h in resultado["hallazgos"]:
            print(f"  [{h['gravedad']}] falta {h['cabecera']}: {h['recomendacion']}")
        if not resultado["hallazgos"]:
            print("  Sin hallazgos: cabeceras completas.")
    return 1 if any(h["gravedad"] == "alta" for h in resultado["hallazgos"]) else 0


if __name__ == "__main__":
    sys.exit(main())
