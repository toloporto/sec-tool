#!/usr/bin/env python3
"""Escáner de puertos TCP con hilos (fase 2 del proyecto).

Uso pensado para auditar tus propios equipos: por defecto escanea
127.0.0.1. Escanea solo equipos tuyos o con autorización expresa.
"""

from __future__ import annotations

import argparse
import socket
import sys
from concurrent.futures import ThreadPoolExecutor


def probe(host: str, port: int, timeout: float = 1.0) -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            return s.connect_ex((host, port)) == 0
    except OSError:
        return False


def escanear(host: str, puertos: range, timeout: float, hilos: int) -> list[int]:
    with ThreadPoolExecutor(max_workers=hilos) as pool:
        resultados = pool.map(lambda p: probe(host, p, timeout), puertos)
    return [p for p, abierto in zip(puertos, resultados) if abierto]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Escanea puertos TCP abiertos de un equipo propio.")
    parser.add_argument("host", nargs="?", default="127.0.0.1",
                        help="Equipo a escanear (defecto: 127.0.0.1, tu propio equipo)")
    parser.add_argument("--desde", type=int, default=1, help="Primer puerto (defecto: 1)")
    parser.add_argument("--hasta", type=int, default=1024, help="Último puerto (defecto: 1024)")
    parser.add_argument("--timeout", type=float, default=1.0, help="Segundos por puerto (defecto: 1)")
    parser.add_argument("--hilos", type=int, default=100, help="Hilos en paralelo (defecto: 100)")
    args = parser.parse_args(argv)

    if not (1 <= args.desde <= args.hasta <= 65535):
        parser.error("los puertos deben cumplir 1 <= --desde <= --hasta <= 65535")

    try:
        ip = socket.gethostbyname(args.host)
    except OSError:
        print(f"Error: no se puede resolver «{args.host}».", file=sys.stderr)
        return 2

    abiertos = escanear(ip, range(args.desde, args.hasta + 1), args.timeout, args.hilos)
    print(f"Puertos abiertos en {args.host} ({ip}), {args.desde}-{args.hasta}:")
    if not abiertos:
        print("  ninguno")
    for puerto in abiertos:
        try:
            servicio = socket.getservbyport(puerto, "tcp")
        except OSError:
            servicio = "desconocido"
        print(f"  {puerto}/tcp  {servicio}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
