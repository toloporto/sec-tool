#!/usr/bin/env python3
"""Bloqueador de IPs atacantes con ufw, en seco por defecto.

Lee las detecciones de reglas.py y propone bloquear en el cortafuegos
las IPs con severidad media o superior. Sin --aplicar no toca nada:
solo muestra los comandos. Con --aplicar los ejecuta (requiere root).

Redes de seguridad:
- Nunca bloquea IPs privadas, de loopback o de enlace local: no puedes
  bloquearte a ti mismo ni a tu red.
- Lista blanca con --permitidas.
- Cada bloqueo se anota con caducidad en un fichero de estado;
  --limpiar-caducados propone retirar los vencidos, porque las IPs se
  reasignan y un bloqueo eterno castiga a un inocente.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

SEVERIDADES_BLOQUEABLES = {"media", "alta", "critica"}


def es_bloqueable(ip: str, permitidas: set[str]) -> bool:
    if ip in permitidas:
        return False
    try:
        direccion = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (direccion.is_private or direccion.is_loopback
                or direccion.is_link_local or direccion.is_multicast
                or direccion.is_reserved or direccion.is_unspecified)


def planificar(detecciones: list[dict], permitidas: set[str],
               horas: int, ahora: datetime | None = None) -> list[dict]:
    ahora = ahora or datetime.now(timezone.utc)
    plan, vistas = [], set()
    for deteccion in detecciones:
        ip = deteccion.get("ip")
        if not ip or ip in vistas:
            continue
        if deteccion.get("severidad") not in SEVERIDADES_BLOQUEABLES:
            continue
        if not es_bloqueable(ip, permitidas):
            continue
        vistas.add(ip)
        plan.append({
            "ip": ip,
            "severidad": deteccion["severidad"],
            "mitre": deteccion.get("mitre"),
            "comando": ["ufw", "deny", "from", ip, "to", "any", "port", "22",
                        "proto", "tcp",
                        "comment", f"sec-tool {deteccion.get('mitre', '')}".strip()],
            "caduca": (ahora + timedelta(hours=horas)).isoformat(timespec="seconds"),
        })
    return plan


def caducados(estado: list[dict], ahora: datetime | None = None) -> list[dict]:
    ahora = ahora or datetime.now(timezone.utc)
    resultado = []
    for bloqueo in estado:
        try:
            caduca = datetime.fromisoformat(bloqueo["caduca"])
        except (KeyError, ValueError):
            continue
        if caduca <= ahora:
            resultado.append({
                "ip": bloqueo["ip"],
                "comando": ["ufw", "delete", "deny", "from", bloqueo["ip"],
                            "to", "any", "port", "22", "proto", "tcp"],
            })
    return resultado


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Propone (o aplica) bloqueos ufw para las IPs detectadas.")
    parser.add_argument("detecciones", nargs="?",
                        help="JSON de detecciones generado por reglas.py")
    parser.add_argument("--aplicar", action="store_true",
                        help="Ejecutar los comandos de verdad (requiere root). "
                             "Sin esto, solo se muestran.")
    parser.add_argument("--horas", type=int, default=24,
                        help="Horas hasta que caduca el bloqueo (defecto: 24)")
    parser.add_argument("--permitidas", default="",
                        help="IPs que nunca se bloquean, separadas por comas")
    parser.add_argument("--estado", type=Path, default=Path("bloqueos.json"),
                        help="Fichero donde anotar bloqueos y caducidades")
    parser.add_argument("--limpiar-caducados", action="store_true",
                        help="Proponer retirar los bloqueos ya caducados")
    args = parser.parse_args(argv)

    if args.limpiar_caducados:
        try:
            estado = json.loads(args.estado.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            estado = []
        plan = caducados(estado)
    else:
        if not args.detecciones:
            parser.error("falta el JSON de detecciones (o usa --limpiar-caducados)")
        try:
            detecciones = json.loads(
                Path(args.detecciones).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as e:
            print(f"Error al leer las detecciones: {e}", file=sys.stderr)
            return 2
        permitidas = {ip.strip() for ip in args.permitidas.split(",") if ip.strip()}
        plan = planificar(detecciones, permitidas, args.horas)

    if not plan:
        print("Nada que bloquear.")
        return 0

    for item in plan:
        print(" ".join(item["comando"]))
    if not args.aplicar:
        print(f"[--seco] {len(plan)} bloqueo(s) propuesto(s); no se ha tocado "
              f"el cortafuegos. Añade --aplicar con sudo para ejecutarlos.")
        return 0

    for item in plan:
        resultado = subprocess.run(item["comando"], capture_output=True, text=True)
        print(resultado.stdout.strip() or resultado.stderr.strip())
        if resultado.returncode != 0:
            return 2
    if not args.limpiar_caducados:
        try:
            estado = json.loads(args.estado.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            estado = []
        estado.extend({"ip": i["ip"], "caduca": i["caduca"]} for i in plan)
        args.estado.write_text(json.dumps(estado, indent=2) + "\n",
                               encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
