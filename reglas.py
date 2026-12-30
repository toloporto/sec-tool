#!/usr/bin/env python3
"""Reglas de detección: convierte el informe del detector en detecciones
con técnica MITRE ATT&CK y severidad.

Uso: python3 reglas.py informe.json
Lee el JSON de detector.py y emite las detecciones ordenadas de mayor a
menor severidad. Código de salida 1 si hay alguna alta o crítica.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ORDEN = {"critica": 0, "alta": 1, "media": 2, "baja": 3}


def detectar(informe: dict) -> list[dict]:
    detecciones = []

    for compromiso in informe.get("posibles_compromisos", []):
        detecciones.append({
            "regla": "acceso_tras_fallos",
            "mitre": "T1078",
            "tecnica": "Valid Accounts",
            "tactica": "Initial Access",
            "severidad": "critica",
            "descripcion": (
                f"Acceso aceptado de {compromiso['usuario']} desde "
                f"{compromiso['ip']} tras {compromiso['intentos_previos']} "
                f"fallos: posible compromiso de la cuenta."),
            "ip": compromiso["ip"],
            "usuario": compromiso["usuario"],
        })

    for distribuido in informe.get("ataques_distribuidos", []):
        detecciones.append({
            "regla": "ataque_distribuido",
            "mitre": "T1110.004",
            "tecnica": "Brute Force: Credential Stuffing",
            "tactica": "Credential Access",
            "severidad": "alta",
            "descripcion": (
                f"{distribuido['ips_distintas_en_ventana']} IPs distintas "
                f"contra {distribuido['usuario']} en "
                f"{distribuido['ventana_minutos']} minutos: patrón de "
                f"credential stuffing distribuido."),
            "usuario": distribuido["usuario"],
        })

    ips_rafaga = set()
    for rafaga in informe.get("rafagas", []):
        ips_rafaga.add(rafaga["ip"])
        detecciones.append({
            "regla": "rafaga_fuerza_bruta",
            "mitre": "T1110.001",
            "tecnica": "Brute Force: Password Guessing",
            "tactica": "Credential Access",
            "severidad": "media",
            "descripcion": (
                f"{rafaga['fallos_en_ventana']} fallos en "
                f"{rafaga['ventana_minutos']} minutos desde "
                f"{rafaga['ip']}: adivinación de contraseñas concentrada."),
            "ip": rafaga["ip"],
        })

    for alerta in informe.get("alerts", []):
        if alerta["ip"] in ips_rafaga:
            continue  # ya cubierta por la regla de ráfaga, más precisa
        detecciones.append({
            "regla": "fuerza_bruta_lenta",
            "mitre": "T1110.001",
            "tecnica": "Brute Force: Password Guessing",
            "tactica": "Credential Access",
            "severidad": "baja",
            "descripcion": (
                f"{alerta['intentos']} fallos acumulados desde "
                f"{alerta['ip']} sin concentración en ventana: goteo o "
                f"ataque lento."),
            "ip": alerta["ip"],
        })

    detecciones.sort(key=lambda d: ORDEN[d["severidad"]])
    return detecciones


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Convierte el informe del detector en detecciones MITRE ATT&CK.")
    parser.add_argument("informe", help="JSON generado por detector.py")
    args = parser.parse_args(argv)

    try:
        informe = json.loads(Path(args.informe).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        print(f"Error al leer el informe: {e}", file=sys.stderr)
        return 2

    detecciones = detectar(informe)
    print(json.dumps(detecciones, indent=2, ensure_ascii=False))
    return 1 if any(d["severidad"] in ("critica", "alta")
                    for d in detecciones) else 0


if __name__ == "__main__":
    sys.exit(main())
