#!/usr/bin/env python3
"""Analizador de logs SSH: cuenta intentos fallidos por IP y genera alertas.

Lee /var/log/auth.log (y rotados .1, .gz si se los pasas), detecta líneas
«Failed password» / «Failed publickey» de sshd y exporta un informe JSON
pensado para integrarse con un SIEM o para ejecutarse desde cron.

Solo usa la biblioteca estándar de Python: no necesita venv ni pip.

Códigos de salida:
    0  sin alertas
    1  hay al menos una IP que supera el umbral
    2  error al leer algún log
"""

from __future__ import annotations

import argparse
import gzip
import ipaddress
import json
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

# Dec 28 10:15:01 equipo sshd[1234]: Failed password for invalid user admin from 203.0.113.7 port 51234 ssh2
# 2026-12-28T10:15:01.123456+01:00 equipo sshd[1234]: Failed password for antolin from 2001:db8::1 port 51234 ssh2
PATRON_FALLO = re.compile(
    r"Failed (?:password|publickey) for (?:invalid user )?(?P<usuario>\S+) "
    r"from (?P<ip>\S+) port \d+"
)
# Dec 28 10:16:01 equipo sshd[1234]: Accepted password for antolin from 203.0.113.7 port 51240 ssh2
PATRON_ACEPTADO = re.compile(
    r"Accepted (?P<metodo>password|publickey) for (?P<usuario>\S+) "
    r"from (?P<ip>\S+) port \d+"
)
PATRON_FECHA = re.compile(
    r"^(?P<fecha>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}\S*)"
)
# Programa que escribió la línea, en formato clásico o ISO:
# «Dec 28 10:15:01 equipo sshd[1234]: ...» / «2026-12-28T10:15:01+01:00 equipo sshd[1234]: ...»
PATRON_PROGRAMA = re.compile(
    r"^(?:[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}\S*)"
    r"\s+\S+\s+(?P<programa>[^\s\[:]+)(?:\[\d+\])?:"
)


def parsear_fecha(texto: str) -> datetime | None:
    """Convierte la fecha del log (clásica o ISO) a datetime, o None."""
    texto = " ".join(texto.split())
    try:
        return datetime.fromisoformat(texto)
    except ValueError:
        pass
    try:
        # Formato clásico sin año: se asume el año actual.
        return datetime.strptime(texto, "%b %d %H:%M:%S").replace(
            year=datetime.now().year)
    except ValueError:
        return None


def abrir_log(ruta: Path):
    """Abre un log normal o comprimido (.gz) en modo texto."""
    if ruta.suffix == ".gz":
        return gzip.open(ruta, "rt", encoding="utf-8", errors="replace")
    return ruta.open(encoding="utf-8", errors="replace")


def analizar(rutas: list[Path], umbral: int, top: int,
             ventana_minutos: int = 10,
             permitidas: set[str] | None = None) -> dict:
    permitidas = permitidas or set()
    intentos: Counter[str] = Counter()
    usuarios: dict[str, Counter[str]] = defaultdict(Counter)
    primera_vez: dict[str, str] = {}
    ultima_vez: dict[str, str] = {}
    programas: Counter[str] = Counter()
    intentos_por_hora: Counter[str] = Counter()
    lineas_por_log: dict[str, int] = {}
    fallos_pam = 0
    lineas_leidas = 0
    aceptados: Counter[str] = Counter()
    posibles_compromisos: list[dict] = []
    momentos: dict[str, list[datetime]] = defaultdict(list)
    momentos_usuario: dict[str, list[tuple[datetime, str]]] = defaultdict(list)

    # De más antiguo a más reciente: con «auth.log*» el shell entrega primero
    # el log actual y luego los rotados, y primera_vez/ultima_vez saldrían
    # al revés si se procesaran en ese orden.
    rutas = sorted(rutas, key=lambda r: r.stat().st_mtime)
    for ruta in rutas:
        lineas_por_log[str(ruta)] = 0
        with abrir_log(ruta) as fichero:
            for linea in fichero:
                lineas_leidas += 1
                lineas_por_log[str(ruta)] += 1
                programa = PATRON_PROGRAMA.match(linea)
                if programa:
                    programas[programa.group("programa")] += 1
                if "authentication failure" in linea:
                    fallos_pam += 1
                aceptado = PATRON_ACEPTADO.search(linea)
                if aceptado:
                    try:
                        ip_ok = str(ipaddress.ip_address(aceptado.group("ip")))
                    except ValueError:
                        ip_ok = None
                    if ip_ok:
                        aceptados[ip_ok] += 1
                        # La señal más grave: una IP que ya acumulaba fallos
                        # suficientes para alertar consigue entrar.
                        if intentos[ip_ok] >= umbral:
                            fecha_ok = PATRON_FECHA.match(linea)
                            posibles_compromisos.append({
                                "ip": ip_ok,
                                "usuario": aceptado.group("usuario"),
                                "metodo": aceptado.group("metodo"),
                                "intentos_previos": intentos[ip_ok],
                                "fecha": fecha_ok.group("fecha") if fecha_ok else None,
                            })
                    continue
                coincidencia = PATRON_FALLO.search(linea)
                if not coincidencia:
                    continue
                ip = coincidencia.group("ip")
                try:
                    ip = str(ipaddress.ip_address(ip))
                except ValueError:
                    continue  # no era una IP válida: línea rara, se ignora
                usuario = coincidencia.group("usuario")
                intentos[ip] += 1
                usuarios[ip][usuario] += 1
                fecha = PATRON_FECHA.match(linea)
                if fecha:
                    momento = parsear_fecha(fecha.group("fecha"))
                    if momento:
                        momentos[ip].append(momento)
                        momentos_usuario[usuario].append((momento, ip))
                    primera_vez.setdefault(ip, fecha.group("fecha"))
                    ultima_vez[ip] = fecha.group("fecha")
                    hora = re.search(r"(\d{2}):\d{2}:\d{2}", fecha.group("fecha"))
                    if hora:
                        intentos_por_hora[hora.group(1)] += 1

    def detalle(ip: str, n: int) -> dict:
        return {
            "ip": ip,
            "intentos": n,
            "usuarios": dict(usuarios[ip].most_common()),
            "primera_vez": primera_vez.get(ip),
            "ultima_vez": ultima_vez.get(ip),
        }

    ordenadas = intentos.most_common()

    # Ráfagas: máximo de fallos de una IP dentro de la ventana temporal.
    # Distingue un ataque concentrado de un goteo repartido en horas.
    ventana = timedelta(minutes=ventana_minutos)
    rafagas = []
    for ip, lista in momentos.items():
        if ip in permitidas:
            continue
        lista.sort()
        mejor = inicio_mejor = 0
        j = 0
        for i, momento in enumerate(lista):
            while momento - lista[j] > ventana:
                j += 1
            if i - j + 1 > mejor:
                mejor, inicio_mejor = i - j + 1, j
        if mejor >= umbral:
            rafagas.append({
                "ip": ip,
                "fallos_en_ventana": mejor,
                "ventana_minutos": ventana_minutos,
                "desde": lista[inicio_mejor].isoformat(timespec="seconds"),
            })
    rafagas.sort(key=lambda r: -r["fallos_en_ventana"])

    # Ataque distribuido: muchas IPs distintas contra el mismo usuario
    # dentro de la ventana, aunque ninguna supere el umbral por sí sola.
    distribuidos = []
    for usuario, lista in momentos_usuario.items():
        lista = sorted((m, ip) for m, ip in lista if ip not in permitidas)
        mejor_ips: set[str] = set()
        j = 0
        for i, (momento, _ip) in enumerate(lista):
            while momento - lista[j][0] > ventana:
                j += 1
            ips_ventana = {ip for _m, ip in lista[j:i + 1]}
            if len(ips_ventana) > len(mejor_ips):
                mejor_ips = ips_ventana
        if len(mejor_ips) >= 10:
            distribuidos.append({
                "usuario": usuario,
                "ips_distintas_en_ventana": len(mejor_ips),
                "ventana_minutos": ventana_minutos,
            })

    return {
        "timestamp": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
        "logs": [str(r) for r in rutas],
        "lineas_leidas": lineas_leidas,
        "lineas_por_log": lineas_por_log,
        "programas": dict(programas.most_common(10)),
        "intentos_por_hora": dict(sorted(intentos_por_hora.items())),
        "fallos_autenticacion_pam": fallos_pam,
        "umbral": umbral,
        "total_failed": sum(intentos.values()),
        "ips_distintas": len(intentos),
        "top_ips": [detalle(ip, n) for ip, n in ordenadas[:top]],
        "alerts": [detalle(ip, n) for ip, n in ordenadas if n >= umbral and ip not in permitidas],
        "total_aceptados": sum(aceptados.values()),
        "aceptados_por_ip": dict(aceptados.most_common()),
        "posibles_compromisos": [c for c in posibles_compromisos if c["ip"] not in permitidas],
        "ventana_minutos": ventana_minutos,
        "rafagas": rafagas,
        "ataques_distribuidos": distribuidos,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Cuenta intentos SSH fallidos por IP en auth.log y alerta si superan un umbral."
    )
    parser.add_argument(
        "logs",
        nargs="*",
        default=["/var/log/auth.log"],
        help="Logs a analizar (admite rotados .1 y .gz). Por defecto: /var/log/auth.log",
    )
    parser.add_argument("--umbral", type=int, default=5,
                        help="Intentos a partir de los que una IP genera alerta (defecto: 5)")
    parser.add_argument("--top", type=int, default=10,
                        help="Cuántas IPs mostrar en top_ips (defecto: 10)")
    parser.add_argument("--ventana-minutos", type=int, default=10,
                        help="Ventana para detectar ráfagas y ataques distribuidos (defecto: 10)")
    parser.add_argument("--permitidas", default="",
                        help="IPs conocidas separadas por comas: no generan alertas")
    parser.add_argument("--salida", type=Path,
                        help="Guardar también el informe JSON en este fichero")
    args = parser.parse_args(argv)

    if args.umbral < 1 or args.top < 1:
        parser.error("--umbral y --top deben ser >= 1")

    rutas = [Path(r) for r in args.logs]
    try:
        permitidas = {ip.strip() for ip in args.permitidas.split(",") if ip.strip()}
        informe = analizar(rutas, args.umbral, args.top,
                           ventana_minutos=args.ventana_minutos,
                           permitidas=permitidas)
    except FileNotFoundError as e:
        print(f"Error: no existe {e.filename}.", file=sys.stderr)
        print("Si es /var/log/auth.log, puede que el servidor SSH no esté instalado "
              "o que tu sistema guarde los logs solo en el journal: prueba "
              "«journalctl -u ssh» o pasa otro log con: detector.py <ruta>", file=sys.stderr)
        return 2
    except PermissionError as e:
        print(f"Error: sin permiso para leer {e.filename}. Prueba con sudo:", file=sys.stderr)
        print(f"  sudo python3 detector.py {' '.join(args.logs)}", file=sys.stderr)
        return 2
    except OSError as e:
        print(f"Error al leer el log: {e}", file=sys.stderr)
        return 2

    texto = json.dumps(informe, indent=2, ensure_ascii=False)
    print(texto)
    if args.salida:
        args.salida.write_text(texto + "\n", encoding="utf-8")

    return 1 if (informe["alerts"] or informe["posibles_compromisos"]
                 or informe["rafagas"] or informe["ataques_distribuidos"]) else 0


if __name__ == "__main__":
    sys.exit(main())
