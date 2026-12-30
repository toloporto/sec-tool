#!/usr/bin/env python3
"""Vigilante: una pasada completa de sec-tool, pensada para systemd timer.

Encadena detector -> reglas, guarda informe y detecciones en un
directorio de estado y resume en una línea para el journal. Es
idempotente: correrlo dos veces seguidas produce el mismo resultado y
no duplica avisos (la deduplicación vive en notificador/exportador).

Código de salida: 0 sin detecciones altas, 1 con alguna alta o crítica,
2 error de lectura.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import detector
import reglas


def pasada(logs: list[Path], salida_dir: Path, umbral: int = 5,
           ventana_minutos: int = 10) -> dict:
    informe = detector.analizar(logs, umbral=umbral, top=10,
                                ventana_minutos=ventana_minutos)
    detecciones = reglas.detectar(informe)
    salida_dir.mkdir(parents=True, exist_ok=True)
    (salida_dir / "informe.json").write_text(
        json.dumps(informe, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8")
    (salida_dir / "detecciones.json").write_text(
        json.dumps(detecciones, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8")
    return {"informe": informe, "detecciones": detecciones}


def resumen(resultado: dict) -> str:
    detecciones = resultado["detecciones"]
    if not detecciones:
        return "sec-tool: sin detecciones."
    peor = detecciones[0]
    return (f"sec-tool: {len(detecciones)} detección(es); la más grave "
            f"{peor['mitre']} ({peor['severidad']}): {peor['descripcion']}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Una pasada de vigilancia: detector + reglas MITRE.")
    parser.add_argument("logs", nargs="*", default=["/var/log/auth.log"],
                        help="Logs a analizar (defecto: /var/log/auth.log)")
    parser.add_argument("--salida-dir", type=Path,
                        default=Path.home() / ".local/state/sec-tool",
                        help="Dónde guardar informe y detecciones")
    parser.add_argument("--umbral", type=int, default=5)
    parser.add_argument("--ventana-minutos", type=int, default=10)
    args = parser.parse_args(argv)

    try:
        resultado = pasada([Path(r) for r in args.logs], args.salida_dir,
                           umbral=args.umbral,
                           ventana_minutos=args.ventana_minutos)
    except OSError as e:
        print(f"sec-tool: error al leer logs: {e}", file=sys.stderr)
        return 2

    print(resumen(resultado))
    graves = any(d["severidad"] in ("alta", "critica")
                 for d in resultado["detecciones"])
    return 1 if graves else 0


if __name__ == "__main__":
    sys.exit(main())
