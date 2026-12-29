#!/usr/bin/env python3
"""Gráficas de actividad SSH: convierte el JSON de detector.py en un HTML.

Genera un único fichero HTML autocontenido (sin JavaScript ni recursos
externos) con gráficas de barras SVG hechas solo con la biblioteca
estándar: intentos por hora, IPs con más intentos y programas que más
escriben en el log. Así sec-tool sigue sin necesitar venv ni pip, a
diferencia de matplotlib.

Uso:
    python3 detector.py ejemplos/auth-ejemplo.log --salida /tmp/informe.json
    python3 graficas.py /tmp/informe.json --salida informe.html

Códigos de salida:
    0  informe generado
    2  error al leer el JSON o al escribir el HTML
"""

from __future__ import annotations

import argparse
import html
import json
import sys
from collections import Counter
from pathlib import Path


def barras_svg(datos: list[tuple[str, int]], color: str = "#2563eb") -> str:
    """Gráfica de barras horizontales en SVG a partir de (etiqueta, valor)."""
    if not datos:
        return "<p>Sin datos.</p>"
    maximo = max(v for _, v in datos) or 1
    ancho_etiqueta, ancho_barra, alto = 180, 420, 26
    filas = []
    for i, (etiqueta, valor) in enumerate(datos):
        y = i * alto
        ancho = round(ancho_barra * valor / maximo)
        filas.append(
            f'<text x="{ancho_etiqueta - 8}" y="{y + 17}" text-anchor="end" '
            f'font-size="13">{html.escape(str(etiqueta))}</text>'
            f'<rect x="{ancho_etiqueta}" y="{y + 4}" width="{ancho}" height="16" '
            f'rx="3" fill="{color}"/>'
            f'<text x="{ancho_etiqueta + ancho + 8}" y="{y + 17}" '
            f'font-size="13">{valor}</text>'
        )
    total_ancho = ancho_etiqueta + ancho_barra + 60
    total_alto = alto * len(datos)
    return (f'<svg width="{total_ancho}" height="{total_alto}" '
            f'viewBox="0 0 {total_ancho} {total_alto}" role="img">'
            + "".join(filas) + "</svg>")


def usuarios_atacados(informe: dict) -> list[tuple[str, int]]:
    """Suma los intentos por usuario entre las IPs del informe."""
    total: Counter[str] = Counter()
    for ip in informe.get("top_ips", []):
        total.update(ip.get("usuarios", {}))
    return total.most_common(10)


def generar_html(informe: dict) -> str:
    por_hora = [(f"{hora}:00", n)
                for hora, n in sorted(informe.get("intentos_por_hora", {}).items())]
    top_ips = [(ip["ip"], ip["intentos"]) for ip in informe.get("top_ips", [])]
    programas = list(informe.get("programas", {}).items())[:10]
    alertas = informe.get("alerts", [])
    filas_alertas = "".join(
        f"<tr><td>{html.escape(a['ip'])}</td><td>{a['intentos']}</td>"
        f"<td>{html.escape(', '.join(a.get('usuarios', {})))}</td>"
        f"<td>{html.escape(str(a.get('primera_vez') or ''))}</td>"
        f"<td>{html.escape(str(a.get('ultima_vez') or ''))}</td></tr>"
        for a in alertas
    ) or '<tr><td colspan="5">Sin alertas.</td></tr>'
    return f"""<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<title>sec-tool — actividad SSH</title>
<style>
body {{ font-family: system-ui, sans-serif; margin: 2rem auto; max-width: 760px; padding: 0 1rem; }}
h1 {{ font-size: 1.4rem; }} h2 {{ font-size: 1.1rem; margin-top: 2rem; }}
.resumen {{ display: flex; gap: 1rem; flex-wrap: wrap; }}
.tarjeta {{ border: 1px solid #ddd; border-radius: 8px; padding: .8rem 1.2rem; }}
.tarjeta b {{ font-size: 1.5rem; display: block; }}
table {{ border-collapse: collapse; }} td, th {{ border: 1px solid #ddd; padding: .35rem .6rem; text-align: left; }}
</style>
</head>
<body>
<h1>sec-tool — actividad SSH</h1>
<p>Informe generado el {html.escape(str(informe.get('timestamp', '')))} a partir de
{html.escape(', '.join(informe.get('logs', [])))}.</p>
<div class="resumen">
<div class="tarjeta"><b>{informe.get('total_failed', 0)}</b>intentos fallidos</div>
<div class="tarjeta"><b>{informe.get('ips_distintas', 0)}</b>IPs distintas</div>
<div class="tarjeta"><b>{len(alertas)}</b>alertas (umbral {informe.get('umbral', '?')})</div>
<div class="tarjeta"><b>{informe.get('lineas_leidas', 0)}</b>líneas leídas</div>
</div>
<h2>Intentos fallidos por hora</h2>
{barras_svg(por_hora)}
<h2>IPs con más intentos</h2>
{barras_svg(top_ips, color="#dc2626")}
<h2>Usuarios más atacados</h2>
{barras_svg(usuarios_atacados(informe), color="#d97706")}
<h2>Programas que más escriben en el log</h2>
{barras_svg(programas, color="#059669")}
<h2>Alertas</h2>
<table>
<tr><th>IP</th><th>Intentos</th><th>Usuarios</th><th>Primera vez</th><th>Última vez</th></tr>
{filas_alertas}
</table>
<p>Generado por <a href="https://github.com/toloporto/sec-tool">sec-tool</a>,
solo con la biblioteca estándar de Python.</p>
</body>
</html>
"""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Convierte el informe JSON de detector.py en un HTML con gráficas SVG.")
    parser.add_argument("informe", type=Path, help="JSON generado por detector.py --salida")
    parser.add_argument("--salida", type=Path, default=Path("informe.html"),
                        help="HTML a generar (defecto: informe.html)")
    args = parser.parse_args(argv)
    try:
        informe = json.loads(args.informe.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        print(f"Error al leer el informe {args.informe}: {e}", file=sys.stderr)
        return 2
    try:
        args.salida.write_text(generar_html(informe), encoding="utf-8")
    except OSError as e:
        print(f"Error al escribir {args.salida}: {e}", file=sys.stderr)
        return 2
    print(f"Informe con gráficas escrito en {args.salida} "
          f"({informe.get('total_failed', 0)} intentos, "
          f"{len(informe.get('alerts', []))} alertas).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
