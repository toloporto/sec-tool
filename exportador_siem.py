#!/usr/bin/env python3
"""Exporta las alertas de detector.py a un SIEM (Wazuh / ELK), fase 5.

Tres salidas, solo biblioteca estándar (sin `requests`, sin venv):

  ndjson         Una línea JSON por alerta (formato ECS simplificado),
                 para que la recoja un agente de Wazuh o Filebeat.
  syslog         Un mensaje UDP por alerta a un colector syslog
                 (p. ej. el manager de Wazuh en el puerto 514).
  elasticsearch  API _bulk de Elasticsearch/OpenSearch, con la clave
                 en variables de entorno, nunca en el código.

Como en el notificador por email, con --estado solo se exporta una IP
la primera vez que supera el umbral o cuando sus intentos se duplican
desde la última exportación: el cron cada hora no inunda el SIEM con
la misma alerta. El estado solo se actualiza si la salida tuvo éxito.

Códigos de salida: 0 ok (exportado o nada nuevo), 2 error.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import socket
import sys
import urllib.request
from pathlib import Path


def construir_eventos(informe: dict, host: str | None = None) -> list[dict]:
    """Convierte las alertas del informe en eventos tipo ECS."""
    eventos = []
    for alerta in informe.get("alerts", []):
        evento = {
            "@timestamp": informe.get("timestamp"),
            "event": {
                "kind": "alert",
                "category": ["authentication"],
                "action": "ssh_failed_login_threshold",
                "dataset": "sec_tool.ssh",
            },
            "source": {"ip": alerta["ip"]},
            "user": {"name": sorted(alerta.get("usuarios", {}))},
            "sec_tool": {
                "intentos": alerta["intentos"],
                "umbral": informe.get("umbral"),
                "usuarios": alerta.get("usuarios", {}),
                "primera_vez": alerta.get("primera_vez"),
                "ultima_vez": alerta.get("ultima_vez"),
            },
            "message": (
                f"SSH: {alerta['intentos']} intentos fallidos desde "
                f"{alerta['ip']} (umbral {informe.get('umbral')})"
            ),
        }
        if host:
            evento["host"] = {"name": host}
        eventos.append(evento)
    return eventos


def filtrar_nuevos(eventos: list[dict], estado: dict) -> list[dict]:
    """Solo IPs nuevas o cuya cifra al menos se duplicó desde el estado."""
    nuevos = []
    for evento in eventos:
        ip = evento["source"]["ip"]
        intentos = evento["sec_tool"]["intentos"]
        anterior = estado.get(ip, 0)
        if anterior == 0 or intentos >= anterior * 2:
            nuevos.append(evento)
    return nuevos


def cargar_estado(ruta: Path | None) -> dict:
    if ruta is None or not ruta.exists():
        return {}
    try:
        datos = json.loads(ruta.read_text(encoding="utf-8"))
        return datos if isinstance(datos, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def guardar_estado(ruta: Path, estado: dict, eventos: list[dict]) -> None:
    for evento in eventos:
        estado[evento["source"]["ip"]] = evento["sec_tool"]["intentos"]
    ruta.write_text(json.dumps(estado, indent=2) + "\n", encoding="utf-8")


def lineas_ndjson(eventos: list[dict]) -> str:
    return "".join(json.dumps(e, ensure_ascii=False) + "\n" for e in eventos)


def enviar_syslog(eventos: list[dict], destino: str) -> None:
    host, _, puerto = destino.rpartition(":")
    if not host or not puerto.isdigit():
        raise ValueError(f"Destino syslog no válido: {destino!r} (usa host:puerto)")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for evento in eventos:
            mensaje = "sec-tool: " + json.dumps(evento, ensure_ascii=False)
            sock.sendto(mensaje.encode("utf-8"), (host, int(puerto)))


def payload_bulk(eventos: list[dict], indice: str) -> bytes:
    lineas = []
    for evento in eventos:
        lineas.append(json.dumps({"index": {"_index": indice}}))
        lineas.append(json.dumps(evento, ensure_ascii=False))
    return ("\n".join(lineas) + "\n").encode("utf-8")


def enviar_elasticsearch(eventos: list[dict], url: str, indice: str) -> None:
    peticion = urllib.request.Request(
        url.rstrip("/") + "/_bulk",
        data=payload_bulk(eventos, indice),
        headers={"Content-Type": "application/x-ndjson"},
        method="POST",
    )
    clave = os.environ.get("SEC_TOOL_ES_API_KEY")
    usuario = os.environ.get("SEC_TOOL_ES_USUARIO")
    password = os.environ.get("SEC_TOOL_ES_CLAVE")
    if clave:
        peticion.add_header("Authorization", f"ApiKey {clave}")
    elif usuario and password:
        credencial = base64.b64encode(f"{usuario}:{password}".encode()).decode()
        peticion.add_header("Authorization", f"Basic {credencial}")
    with urllib.request.urlopen(peticion, timeout=15) as respuesta:
        cuerpo = json.loads(respuesta.read().decode("utf-8"))
    if cuerpo.get("errors"):
        raise RuntimeError(f"Elasticsearch rechazó algún documento: {cuerpo}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Exporta las alertas SSH de detector.py a Wazuh/ELK."
    )
    parser.add_argument("informe", type=Path, help="JSON generado por detector.py")
    parser.add_argument("--formato", choices=["ndjson", "syslog", "elasticsearch"],
                        default="ndjson")
    parser.add_argument("--salida", type=Path,
                        help="ndjson: fichero al que añadir (defecto: pantalla)")
    parser.add_argument("--syslog", metavar="HOST:PUERTO",
                        help="Colector syslog UDP, p. ej. 192.168.1.10:514")
    parser.add_argument("--url", help="URL de Elasticsearch, p. ej. https://localhost:9200")
    parser.add_argument("--indice", default="sec-tool-ssh",
                        help="Índice de Elasticsearch (defecto: sec-tool-ssh)")
    parser.add_argument("--host", help="Nombre del equipo de origen (campo host.name)")
    parser.add_argument("--estado", type=Path,
                        help="Fichero de estado para no reexportar la misma alerta")
    parser.add_argument("--seco", action="store_true",
                        help="Muestra lo que se exportaría, sin enviar ni guardar estado")
    args = parser.parse_args(argv)

    try:
        informe = json.loads(args.informe.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        print(f"Error al leer el informe: {e}", file=sys.stderr)
        return 2

    eventos = construir_eventos(informe, host=args.host)
    estado = cargar_estado(args.estado)
    if args.estado:
        eventos = filtrar_nuevos(eventos, estado)

    if not eventos:
        print("Sin alertas nuevas que exportar.")
        return 0

    if args.seco:
        if args.formato == "elasticsearch":
            print(payload_bulk(eventos, args.indice).decode("utf-8"), end="")
        else:
            print(lineas_ndjson(eventos), end="")
        print(f"(--seco: {len(eventos)} evento(s), nada enviado)", file=sys.stderr)
        return 0

    try:
        if args.formato == "ndjson":
            texto = lineas_ndjson(eventos)
            if args.salida:
                with args.salida.open("a", encoding="utf-8") as fichero:
                    fichero.write(texto)
            else:
                print(texto, end="")
        elif args.formato == "syslog":
            if not args.syslog:
                parser.error("--formato syslog necesita --syslog HOST:PUERTO")
            enviar_syslog(eventos, args.syslog)
        else:
            if not args.url:
                parser.error("--formato elasticsearch necesita --url")
            enviar_elasticsearch(eventos, args.url, args.indice)
    except (OSError, ValueError, RuntimeError) as e:
        print(f"Error al exportar: {e}", file=sys.stderr)
        print("El estado no se actualiza: el siguiente cron reintentará.",
              file=sys.stderr)
        return 2

    if args.estado:
        guardar_estado(args.estado, estado, eventos)
    print(f"Exportado(s) {len(eventos)} evento(s) en formato {args.formato}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
