#!/usr/bin/env python3
"""Auditor de actualizaciones (curso 2, lección 5).

Revisa las imágenes Docker locales: avisa de las que usan la etiqueta
`latest` —no sabes qué versión corres ni cuándo cambia— y de las
creadas hace más de N días, candidatas a tener parches pendientes.
No actualiza nada: informar primero, actualizar con cabeza después.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from datetime import datetime, timezone


def analizar(imagenes: list[dict], dias_max: int = 90,
             ahora: datetime | None = None) -> list[dict]:
    ahora = ahora or datetime.now(timezone.utc)
    hallazgos = []
    for img in imagenes:
        nombre = f"{img.get('Repository','?')}:{img.get('Tag','?')}"
        if img.get("Tag") in ("latest", "<none>"):
            hallazgos.append({"imagen": nombre, "gravedad": "media",
                              "motivo": "etiqueta latest o sin etiqueta: versión no fijada"})
        creado = img.get("CreatedAt", "")
        try:
            fecha = datetime.strptime(creado[:19], "%Y-%m-%d %H:%M:%S")
            fecha = fecha.replace(tzinfo=timezone.utc)
            edad = (ahora - fecha).days
        except ValueError:
            continue
        if edad > dias_max:
            hallazgos.append({"imagen": nombre, "gravedad": "baja",
                              "motivo": f"imagen de hace {edad} días"})
    return hallazgos


def imagenes_locales() -> list[dict]:
    salida = subprocess.run(
        ["docker", "images", "--format", "{{json .}}"],
        capture_output=True, text=True, timeout=30)
    if salida.returncode != 0:
        raise RuntimeError(salida.stderr.strip() or "docker no responde")
    return [json.loads(linea) for linea in salida.stdout.splitlines() if linea]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dias", type=int, default=90)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        hallazgos = analizar(imagenes_locales(), dias_max=args.dias)
    except (RuntimeError, subprocess.SubprocessError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(hallazgos, indent=2, ensure_ascii=False))
    elif not hallazgos:
        print("Imágenes fijadas y recientes.")
    else:
        for h in hallazgos:
            print(f"[{h['gravedad']}] {h['imagen']}: {h['motivo']}")
    return 1 if any(h["gravedad"] == "media" for h in hallazgos) else 0


if __name__ == "__main__":
    raise SystemExit(main())
