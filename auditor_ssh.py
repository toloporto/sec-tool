#!/usr/bin/env python3
"""Auditor de configuración SSH: puntúa sshd_config y recomienda mejoras.

Lee /etc/ssh/sshd_config (o la ruta que se le pase), aplica los valores
por defecto de OpenSSH cuando una directiva no aparece y devuelve un
informe JSON con puntuación 0-100 y hallazgos ordenados por gravedad.

Si el fichero no existe, lo interpreta como «sin servidor SSH», que es
la postura más segura: no hay puerta que atacar.

Solo biblioteca estándar. Códigos de salida: 0 sin hallazgos graves,
1 con hallazgos graves, 2 error de lectura.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

# Valores por defecto de OpenSSH cuando la directiva no está en el fichero.
DEFECTOS = {
    "port": "22",
    "permitrootlogin": "prohibit-password",
    "passwordauthentication": "yes",
    "pubkeyauthentication": "yes",
    "maxauthtries": "6",
    "x11forwarding": "no",
    "allowusers": None,
    "allowgroups": None,
}


def leer_config(texto: str) -> dict[str, str]:
    """Extrae directivas globales. En sshd gana el primer valor obtenido;
    las directivas dentro de bloques Match no son globales y se ignoran."""
    config: dict[str, str] = {}
    for linea in texto.splitlines():
        linea = linea.strip()
        if not linea or linea.startswith("#"):
            continue
        if linea.lower().startswith("match "):
            break  # todo lo siguiente es condicional, no global
        partes = re.split(r"[\s=]+", linea, maxsplit=1)
        if len(partes) == 2:
            config.setdefault(partes[0].lower(), partes[1].strip())
    return config


def auditar(texto: str | None) -> dict:
    if texto is None:
        return {
            "estado": "sin_servidor",
            "puntuacion": 100,
            "hallazgos": [],
            "nota": "No hay sshd_config: sin servidor SSH no hay puerta "
                    "que atacar. Es la postura más segura.",
        }

    config = {**DEFECTOS, **leer_config(texto)}
    hallazgos = []

    def hallazgo(gravedad, directiva, valor, mensaje, puntos):
        hallazgos.append({
            "gravedad": gravedad, "directiva": directiva, "valor": valor,
            "mensaje": mensaje, "puntos": puntos,
        })

    if config["passwordauthentication"].lower() == "yes":
        hallazgo("alta", "PasswordAuthentication", "yes",
                 "La contraseña permite fuerza bruta. Usa claves y pon "
                 "PasswordAuthentication no.", 30)
    if config["permitrootlogin"].lower() == "yes":
        hallazgo("alta", "PermitRootLogin", "yes",
                 "Root puede entrar directamente, y es el primer usuario "
                 "que prueba todo atacante. Pon PermitRootLogin no.", 25)
    elif config["permitrootlogin"].lower() not in ("no", "prohibit-password",
                                                   "forced-commands-only"):
        hallazgo("media", "PermitRootLogin", config["permitrootlogin"],
                 "Valor poco restrictivo para root; usa no o "
                 "prohibit-password.", 10)
    if not config["allowusers"] and not config["allowgroups"]:
        hallazgo("media", "AllowUsers", None,
                 "Sin AllowUsers/AllowGroups cualquier usuario del sistema "
                 "puede intentar entrar. Limita a tus usuarios.", 15)
    try:
        intentos = int(config["maxauthtries"])
    except (TypeError, ValueError):
        intentos = 6
    if intentos > 3:
        hallazgo("baja", "MaxAuthTries", str(intentos),
                 "Muchos intentos por conexión facilitan la fuerza bruta; "
                 "3 es un buen valor.", 10)
    if config["x11forwarding"].lower() == "yes":
        hallazgo("baja", "X11Forwarding", "yes",
                 "X11Forwarding amplía la superficie de ataque si no lo "
                 "necesitas.", 5)
    if config["port"] == "22":
        hallazgo("info", "Port", "22",
                 "El puerto 22 recibe todo el ruido de escaneo. Cambiarlo "
                 "no protege, solo limpia los logs.", 0)

    orden = {"alta": 0, "media": 1, "baja": 2, "info": 3}
    hallazgos.sort(key=lambda h: orden[h["gravedad"]])
    puntuacion = max(0, 100 - sum(h["puntos"] for h in hallazgos))
    return {
        "estado": "con_servidor",
        "puntuacion": puntuacion,
        "configuracion_efectiva": {k: v for k, v in config.items()},
        "hallazgos": hallazgos,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Puntúa la configuración del servidor SSH y recomienda mejoras.")
    parser.add_argument("config", nargs="?", default="/etc/ssh/sshd_config",
                        help="Ruta de sshd_config (defecto: /etc/ssh/sshd_config)")
    args = parser.parse_args(argv)

    ruta = Path(args.config)
    try:
        texto = ruta.read_text(encoding="utf-8", errors="replace")
    except FileNotFoundError:
        texto = None
    except OSError as e:
        print(f"Error al leer {ruta}: {e}", file=sys.stderr)
        return 2

    informe = auditar(texto)
    print(json.dumps(informe, indent=2, ensure_ascii=False))
    graves = any(h["gravedad"] == "alta" for h in informe["hallazgos"])
    return 1 if graves else 0


if __name__ == "__main__":
    sys.exit(main())
