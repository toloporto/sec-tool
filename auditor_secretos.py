#!/usr/bin/env python3
"""Auditor de secretos (curso 2, lección 4).

Busca en ficheros y directorios patrones de claves y contraseñas, y
avisa si un fichero con secretos es legible por todo el mundo.
Nunca imprime el valor del secreto: solo dónde está y de qué tipo.
"""
from __future__ import annotations

import argparse
import json
import re
import stat
import sys
from pathlib import Path

PATRONES = [
    ("clave privada", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "crítica"),
    ("token GitHub", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "crítica"),
    ("clave AWS", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "crítica"),
    ("clave API genérica", re.compile(r"(?i)\b(api[_-]?key|secret|token|password|passwd)\s*[:=]\s*['\"]?[^\s'\"]{8,}"), "alta"),
]
IGNORAR_DIRS = {".git", "__pycache__", "node_modules", ".venv"}
EXTENSIONES = {".py", ".env", ".json", ".yml", ".yaml", ".toml", ".ini",
               ".cfg", ".sh", ".txt", ".md", ""}


def escanear_texto(texto: str) -> list[dict]:
    hallazgos = []
    for numero, linea in enumerate(texto.splitlines(), 1):
        if "environ" in linea or "getenv" in linea:
            continue  # leer de entorno es la práctica correcta
        for tipo, patron, gravedad in PATRONES:
            if patron.search(linea):
                hallazgos.append({"linea": numero, "tipo": tipo,
                                  "gravedad": gravedad})
                break
    return hallazgos


def escanear_ruta(ruta: Path) -> list[dict]:
    resultados = []
    ficheros = [ruta] if ruta.is_file() else [
        p for p in ruta.rglob("*")
        if p.is_file() and not (set(p.parts) & IGNORAR_DIRS)
        and p.suffix in EXTENSIONES and p.stat().st_size < 1_000_000]
    for fichero in ficheros:
        try:
            texto = fichero.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        hallazgos = escanear_texto(texto)
        if not hallazgos:
            continue
        modo = stat.S_IMODE(fichero.stat().st_mode)
        for h in hallazgos:
            resultados.append({"fichero": str(fichero), **h,
                               "permisos": oct(modo),
                               "legible_por_todos": bool(modo & 0o004)})
    return resultados


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rutas", nargs="+", help="Ficheros o directorios")
    parser.add_argument("--json", action="store_true", help="Salida JSON")
    args = parser.parse_args(argv)
    todos = []
    for ruta in args.rutas:
        p = Path(ruta)
        if not p.exists():
            print(f"No existe: {ruta}", file=sys.stderr)
            return 2
        todos.extend(escanear_ruta(p))
    if args.json:
        print(json.dumps(todos, indent=2, ensure_ascii=False))
    elif not todos:
        print("Sin secretos a la vista.")
    else:
        for h in todos:
            extra = " ¡legible por todos!" if h["legible_por_todos"] else ""
            print(f"[{h['gravedad']}] {h['fichero']}:{h['linea']} "
                  f"{h['tipo']} (permisos {h['permisos']}){extra}")
    return 1 if any(h["gravedad"] in ("crítica", "alta") for h in todos) else 0


if __name__ == "__main__":
    raise SystemExit(main())
