#!/usr/bin/env python3
"""Auditor de secretos y credenciales.

Busca en ficheros, directorios y en el historial completo de Git
patrones de claves y contraseñas, y comprueba que los ficheros de
configuración sensibles no sean accesibles por grupo ni por otros.
Nunca imprime el valor del secreto: solo dónde está y de qué tipo.

Lección: borrar un secreto del fichero actual no basta si quedó en un
commit anterior. Si aparece en el historial, hay que revocar o rotar
esa credencial; reescribir el historial por sí solo no la invalida.
"""
from __future__ import annotations

import argparse
import html as html_mod
import subprocess
import json
import re
import stat
import sys
from pathlib import Path

PATRONES = [
    ("clave privada", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "crítica"),
    ("token GitHub", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "crítica"),
    ("clave AWS", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "crítica"),
    ("clave API genérica", re.compile(r"(?i)\b(api[_-]?key|secret|token|password|passwd)\s*[:=]\s*['\"]?[^\s'\"]{8,}"), "alta"),
    # Nombres en español: SEC_TOOL_SMTP_CLAVE era el punto ciego anterior.
    ("credencial en configuración", re.compile(
        r"(?i)\b[\w-]*(?:clave|contrase(?:ñ|n)a|secreto|credencial)[\w-]*"
        r"\s*=\s*['\"]?[^\s'\"#]{8,}"), "alta"),
]
# Valores de ejemplo o referencias a otra variable no son secretos.
MARCADORES = ("ejemplo", "example", "changeme", "cambiame", "tu_clave",
              "your_", "xxxx", "<", "${", "$", "none", "null", "true",
              "false", "os.environ", "getenv", "environ.get", "(",
              "contraseña-de-aplicación", "contrasena-de-aplicacion",
              "=secreto", "=secret", "=password", "=contraseña")
IGNORAR_DIRS = {".git", "__pycache__", "node_modules", ".venv"}
EXTENSIONES = {".py", ".env", ".json", ".yml", ".yaml", ".toml", ".ini",
               ".cfg", ".sh", ".txt", ".md", ""}


def escanear_texto(texto: str) -> list[dict]:
    hallazgos = []
    for numero, linea in enumerate(texto.splitlines(), 1):
        minuscula = linea.lower()
        if "environ" in minuscula or "getenv" in minuscula:
            continue  # leer de entorno es la práctica correcta
        if any(m in minuscula.split("=", 1)[-1] for m in MARCADORES):
            continue  # ejemplo, marcador o referencia, no un valor real
        for tipo, patron, gravedad in PATRONES:
            if patron.search(linea):
                hallazgos.append({"linea": numero, "tipo": tipo,
                                  "gravedad": gravedad})
                break
    return hallazgos


def escanear_ruta(ruta: Path) -> list[dict]:
    resultados = []
    ficheros = [ruta] if ruta.is_file() else [
        p for p in ruta.rglob("*")
        if p.is_file() and not (set(p.parts) & IGNORAR_DIRS)
        and p.suffix in EXTENSIONES and p.stat().st_size < 1_000_000]
    for fichero in ficheros:
        try:
            texto = fichero.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        hallazgos = escanear_texto(texto)
        if not hallazgos:
            continue
        modo = stat.S_IMODE(fichero.stat().st_mode)
        for h in hallazgos:
            resultados.append({"fichero": str(fichero), **h,
                               "permisos": oct(modo),
                               "legible_por_todos": bool(modo & 0o004)})
    return resultados



NOMBRES_SENSIBLES = re.compile(
    r"(?i)(^|/)(\.env($|\.)|[^/]*\.env$|[^/]*\.(pem|key|p12|pfx)$"
    r"|id_(rsa|ed25519|ecdsa|dsa)$"
    r"|[^/]*(secret|secreto|credencial|credential|clave)[^/]*"
    r"\.(env|json|ya?ml|toml|ini|cfg|txt)$)")


def _git(repo: Path, *args: str) -> str:
    r = subprocess.run(["git", "-C", str(repo), *args],
                       capture_output=True, text=True, timeout=120)
    if r.returncode:
        raise ValueError(r.stderr.strip() or "git falló")
    return r.stdout


def escanear_historial_git(repo: Path) -> list[dict]:
    """Busca secretos en líneas añadidas en cualquier commit.

    También avisa de ficheros sensibles que hayan entrado alguna vez,
    aunque hoy ya no existan. Nunca devuelve el valor encontrado.
    """
    hallazgos, vistos = [], set()
    parche = _git(repo, "log", "--all", "-p", "-U0", "--no-color",
                  "--pretty=format:COMMIT %H")
    commit, fichero = "", ""
    for linea in parche.splitlines():
        if linea.startswith("COMMIT "):
            commit = linea.split()[1][:12]
        elif linea.startswith("+++ b/"):
            fichero = linea[6:]
        elif linea.startswith("+") and not linea.startswith("+++"):
            for h in escanear_texto(linea[1:]):
                clave = (commit, fichero, h["tipo"])
                if clave not in vistos:
                    vistos.add(clave)
                    hallazgos.append({"origen": "historial-git",
                                      "commit": commit, "fichero": fichero,
                                      "tipo": h["tipo"],
                                      "gravedad": h["gravedad"]})
    nombres = _git(repo, "log", "--all", "--name-only",
                   "--pretty=format:COMMIT %H")
    commit = ""
    for linea in nombres.splitlines():
        if linea.startswith("COMMIT "):
            commit = linea.split()[1][:12]
        elif linea and not linea.endswith((".example", ".sample", ".pub")) \
                and NOMBRES_SENSIBLES.search(linea):
            clave = ("fichero", commit, linea)
            if clave not in vistos:
                vistos.add(clave)
                hallazgos.append({"origen": "historial-git",
                                  "commit": commit, "fichero": linea,
                                  "tipo": "fichero sensible en el historial",
                                  "gravedad": "alta"})
    return hallazgos


def revisar_permisos(rutas) -> list[dict]:
    """Comprueba permisos 600 en ficheros y 700 en directorios sensibles."""
    hallazgos = []
    for ruta in rutas:
        ruta = Path(ruta).expanduser()
        candidatos = [ruta]
        if ruta.is_dir():
            candidatos += [p for p in ruta.rglob("*")
                           if p.is_file() and not p.name.endswith(".pub")
                           and NOMBRES_SENSIBLES.search(str(p))]
        for p in candidatos:
            if not p.exists():
                hallazgos.append({"origen": "permisos", "fichero": str(p),
                                  "tipo": "no existe", "gravedad": "media",
                                  "permisos": "-", "recomendado": "-"})
                continue
            modo = stat.S_IMODE(p.stat().st_mode)
            recomendado = 0o700 if p.is_dir() else 0o600
            if modo & 0o077:
                hallazgos.append({
                    "origen": "permisos", "fichero": str(p),
                    "tipo": "accesible por grupo u otros",
                    "gravedad": "alta", "permisos": oct(modo),
                    "recomendado": oct(recomendado)})
    return hallazgos



def _barras(conteo: dict, color: str) -> str:
    if not conteo:
        return "<p>Sin hallazgos.</p>"
    maximo = max(conteo.values()) or 1
    filas = []
    for i, (etiqueta, valor) in enumerate(sorted(conteo.items())):
        y = i * 28
        ancho = round(360 * valor / maximo)
        filas.append(
            f'<text x="172" y="{y + 18}" text-anchor="end" font-size="13">'
            f'{html_mod.escape(str(etiqueta))}</text>'
            f'<rect x="180" y="{y + 4}" width="{ancho}" height="17" rx="3" '
            f'fill="{color}"/><text x="{188 + ancho}" y="{y + 18}" '
            f'font-size="13">{valor}</text>')
    alto = 28 * len(conteo)
    return (f'<svg width="620" height="{alto}" viewBox="0 0 620 {alto}" '
            f'role="img">{"".join(filas)}</svg>')


def generar_html(hallazgos: list[dict]) -> str:
    """Panel gráfico autocontenido: sin JavaScript ni recursos externos.

    Nunca incluye valores de secretos, solo tipos, rutas y permisos.
    """
    por_gravedad, por_origen = {}, {}
    for h in hallazgos:
        por_gravedad[h["gravedad"]] = por_gravedad.get(h["gravedad"], 0) + 1
        origen = h.get("origen", "ficheros")
        por_origen[origen] = por_origen.get(origen, 0) + 1
    estado = "✅ Sin secretos a la vista ni permisos inseguros" if not hallazgos \
        else f"⚠️ {len(hallazgos)} hallazgo(s): revoca o rota la credencial afectada"
    color = "#15803d" if not hallazgos else "#b91c1c"
    filas = "".join(
        "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
            html_mod.escape(str(h["gravedad"])),
            html_mod.escape(str(h.get("origen", "ficheros"))),
            html_mod.escape(str(h.get("fichero", ""))),
            html_mod.escape(str(h["tipo"])))
        for h in hallazgos) or \
        '<tr><td colspan="4">Nada que corregir.</td></tr>'
    return f"""<!DOCTYPE html>
<html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>sec-tool · Auditor de credenciales</title>
<style>
body{{font-family:system-ui,sans-serif;margin:2rem auto;max-width:760px;
padding:0 1rem;color:#111827;background:#f9fafb}}
h1{{font-size:1.5rem}} .estado{{font-size:1.15rem;font-weight:700;
color:{color};background:#fff;border:1px solid #e5e7eb;border-radius:12px;
padding:1rem}} section{{background:#fff;border:1px solid #e5e7eb;
border-radius:12px;padding:1rem;margin-top:1rem;overflow-x:auto}}
table{{border-collapse:collapse;width:100%}} td,th{{text-align:left;
padding:.45rem;border-bottom:1px solid #e5e7eb;font-size:.92rem}}
small{{color:#6b7280}}</style></head><body>
<h1>🔐 sec-tool · Auditor de credenciales</h1>
<p class="estado">{html_mod.escape(estado)}</p>
<section><h2>Hallazgos por gravedad</h2>{_barras(por_gravedad, "#b91c1c")}</section>
<section><h2>Hallazgos por origen</h2>{_barras(por_origen, "#2563eb")}</section>
<section><h2>Detalle</h2><table><tr><th>Gravedad</th><th>Origen</th>
<th>Fichero</th><th>Tipo</th></tr>{filas}</table>
<p><small>El informe nunca contiene valores de secretos. Si un secreto
quedó en el historial de Git, hay que revocarlo o rotarlo: borrarlo no
basta. Permisos recomendados: 600 en ficheros, 700 en directorios.</small></p>
</section></body></html>
"""


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rutas", nargs="*", help="Ficheros o directorios")
    parser.add_argument("--historial-git", metavar="REPO",
                        help="Escanea también todos los commits del repo")
    parser.add_argument("--permisos", nargs="+", metavar="RUTA",
                        help="Exige 600 en ficheros y 700 en directorios")
    parser.add_argument("--json", action="store_true", help="Salida JSON")
    parser.add_argument("--html", metavar="RUTA",
                        help="Genera un panel gráfico HTML autocontenido")
    args = parser.parse_args(argv)
    if not args.rutas and not args.historial_git and not args.permisos:
        parser.error("indica rutas, --historial-git o --permisos")
    todos = []
    for ruta in args.rutas:
        p = Path(ruta)
        if not p.exists():
            print(f"No existe: {ruta}", file=sys.stderr)
            return 2
        todos.extend(escanear_ruta(p))
    if args.historial_git:
        try:
            todos.extend(escanear_historial_git(Path(args.historial_git)))
        except (ValueError, subprocess.SubprocessError) as e:
            print(f"No se pudo leer el historial: {e}", file=sys.stderr)
            return 2
    if args.permisos:
        todos.extend(revisar_permisos(args.permisos))
    if args.html:
        Path(args.html).write_text(generar_html(todos), encoding="utf-8")
        print(f"Panel gráfico escrito en {args.html}")
    if args.json:
        print(json.dumps(todos, indent=2, ensure_ascii=False))
    elif not todos:
        print("Sin secretos a la vista ni permisos inseguros.")
    else:
        for h in todos:
            if h.get("origen") == "historial-git":
                print(f"[{h['gravedad']}] historial {h['commit']} "
                      f"{h['fichero']}: {h['tipo']}. Revoca o rota la "
                      "credencial; borrarla no basta.")
            elif h.get("origen") == "permisos":
                print(f"[{h['gravedad']}] {h['fichero']}: {h['tipo']} "
                      f"(permisos {h['permisos']}, recomendado "
                      f"{h['recomendado']})")
            else:
                extra = " ¡legible por todos!" if h["legible_por_todos"] else ""
                print(f"[{h['gravedad']}] {h['fichero']}:{h['linea']} "
                      f"{h['tipo']} (permisos {h['permisos']}){extra}")
    return 1 if any(h["gravedad"] in ("crítica", "alta") for h in todos) else 0


if __name__ == "__main__":
    raise SystemExit(main())
