#!/usr/bin/env python3
"""Notificador por email de sec-tool (fase 3): avisa solo de alertas nuevas.

Lee el informe JSON que genera detector.py (--salida) y lo compara con un
fichero de estado donde quedan las IPs ya avisadas. Sin esto, un cron cada
hora reenviaría la misma alerta mientras la IP siga en el log (semanas).

Avisa cuando:
  - una IP en alerta no se había avisado nunca, o
  - sus intentos se han duplicado desde el último aviso (escalada).

El envío usa SMTP con variables de entorno; ninguna contraseña va en el
código ni en el repositorio:

  SEC_TOOL_SMTP_HOST      p. ej. smtp.gmail.com
  SEC_TOOL_SMTP_PUERTO    defecto: 587 (STARTTLS)
  SEC_TOOL_SMTP_USUARIO   cuenta que envía
  SEC_TOOL_SMTP_CLAVE     contraseña de aplicación (no la de la cuenta)
  SEC_TOOL_DESTINO        a quién avisar (defecto: el propio usuario)

Códigos de salida:
  0  nada nuevo que avisar, o aviso enviado
  2  error de configuración o de envío (el estado NO se actualiza,
     así el siguiente cron reintenta el aviso)
"""

from __future__ import annotations

import argparse
import json
import os
import smtplib
import sys
from email.message import EmailMessage
from pathlib import Path


def alertas_nuevas(informe: dict, estado: dict) -> list[dict]:
    """Alertas del informe que merecen aviso según lo ya avisado."""
    avisadas = estado.get("avisadas", {})
    nuevas = []
    for alerta in informe.get("alerts", []):
        anterior = avisadas.get(alerta["ip"])
        if anterior is None:
            nuevas.append({**alerta, "motivo": "nueva"})
        elif alerta["intentos"] >= 2 * anterior["intentos"]:
            nuevas.append({**alerta, "motivo": "escalada",
                           "intentos_anteriores": anterior["intentos"]})
    return nuevas


def actualizar_estado(estado: dict, nuevas: list[dict], informe: dict) -> dict:
    avisadas = dict(estado.get("avisadas", {}))
    for alerta in nuevas:
        avisadas[alerta["ip"]] = {
            "intentos": alerta["intentos"],
            "ultima_vez": alerta.get("ultima_vez"),
            "avisado_en": informe.get("timestamp"),
        }
    return {"avisadas": avisadas}


def componer_correo(nuevas: list[dict], informe: dict,
                   remitente: str, destino: str) -> EmailMessage:
    correo = EmailMessage()
    correo["From"] = remitente
    correo["To"] = destino
    correo["Subject"] = (
        f"[sec-tool] {len(nuevas)} alerta(s) SSH nueva(s) "
        f"en {informe.get('timestamp', 'tu equipo')}"
    )
    lineas = [
        "sec-tool ha detectado actividad SSH que supera el umbral:",
        "",
    ]
    for alerta in nuevas:
        usuarios = ", ".join(
            f"{u} ({n})" for u, n in alerta.get("usuarios", {}).items()
        ) or "—"
        if alerta["motivo"] == "escalada":
            detalle = (f"escalada: {alerta['intentos_anteriores']} → "
                       f"{alerta['intentos']} intentos")
        else:
            detalle = f"nueva: {alerta['intentos']} intentos"
        lineas += [
            f"- {alerta['ip']}: {detalle}",
            f"  usuarios atacados: {usuarios}",
            f"  primera vez: {alerta.get('primera_vez')} · "
            f"última vez: {alerta.get('ultima_vez')}",
        ]
    lineas += [
        "",
        f"Total de intentos fallidos en el informe: "
        f"{informe.get('total_failed')} desde "
        f"{informe.get('ips_distintas')} IP(s).",
        "No se volverá a avisar de estas IPs salvo que sus intentos "
        "se dupliquen.",
    ]
    correo.set_content("\n".join(lineas) + "\n")
    return correo


def enviar(correo: EmailMessage) -> None:
    host = os.environ.get("SEC_TOOL_SMTP_HOST")
    usuario = os.environ.get("SEC_TOOL_SMTP_USUARIO")
    clave = os.environ.get("SEC_TOOL_SMTP_CLAVE")
    if not (host and usuario and clave):
        raise RuntimeError(
            "faltan variables SEC_TOOL_SMTP_HOST / _USUARIO / _CLAVE; "
            "prueba primero con --seco para ver el correo sin enviarlo"
        )
    puerto = int(os.environ.get("SEC_TOOL_SMTP_PUERTO", "587"))
    with smtplib.SMTP(host, puerto, timeout=30) as servidor:
        servidor.starttls()
        servidor.login(usuario, clave)
        servidor.send_message(correo)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Avisa por email de las alertas SSH nuevas de sec-tool."
    )
    parser.add_argument("informe", type=Path,
                        help="Informe JSON generado por detector.py --salida")
    parser.add_argument("--estado", type=Path,
                        default=Path("sec-tool-estado.json"),
                        help="Fichero con las IPs ya avisadas "
                             "(defecto: sec-tool-estado.json)")
    parser.add_argument("--seco", action="store_true",
                        help="Muestra el correo sin enviarlo y sin "
                             "actualizar el estado")
    args = parser.parse_args(argv)

    try:
        informe = json.loads(args.informe.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        print(f"Error al leer el informe {args.informe}: {e}", file=sys.stderr)
        return 2

    estado = {}
    if args.estado.exists():
        try:
            estado = json.loads(args.estado.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as e:
            print(f"Error al leer el estado {args.estado}: {e}",
                  file=sys.stderr)
            return 2

    nuevas = alertas_nuevas(informe, estado)
    if not nuevas:
        print("Sin alertas nuevas: no se envía nada.")
        return 0

    remitente = os.environ.get("SEC_TOOL_SMTP_USUARIO", "sec-tool@localhost")
    destino = os.environ.get("SEC_TOOL_DESTINO", remitente)
    correo = componer_correo(nuevas, informe, remitente, destino)

    if args.seco:
        # Legible en terminal: cabeceras + cuerpo ya decodificado.
        print(f"De: {correo['From']}\nPara: {correo['To']}\n"
              f"Asunto: {correo['Subject']}\n")
        print(correo.get_content())
        print(f"[--seco] {len(nuevas)} alerta(s) nueva(s); "
              "no se ha enviado nada ni actualizado el estado.")
        return 0

    try:
        enviar(correo)
    except (RuntimeError, OSError, smtplib.SMTPException) as e:
        print(f"Error al enviar el aviso: {e}", file=sys.stderr)
        print("El estado no se actualiza: el siguiente cron reintentará.",
              file=sys.stderr)
        return 2

    args.estado.write_text(
        json.dumps(actualizar_estado(estado, nuevas, informe),
                   indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    print(f"Aviso enviado a {destino} con {len(nuevas)} alerta(s) nueva(s).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
