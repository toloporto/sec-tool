# vigia-linux — Caja de herramientas de ciberdefensa para Linux

[![Tests](https://github.com/toloporto/vigia-linux/actions/workflows/tests.yml/badge.svg)](https://github.com/toloporto/vigia-linux/actions/workflows/tests.yml)

Caja de herramientas de ciberdefensa para Linux, construida lección a
lección sobre una máquina real con Linux Mint: análisis de logs SSH y
alertas por email, exportación a SIEM (Wazuh/ELK), reglas MITRE ATT&CK,
bloqueo con ufw, vigilante horario con systemd, auditoría web
(cabeceras, autenticación, HTTPS en la LAN), secretos y credenciales
(incluido el historial de Git) y actualizaciones de imágenes Docker,
con informes gráficos HTML.

Solo usa la biblioteca estándar de Python: **no necesita venv ni
instalar paquetes** (Python 3 ya viene en Linux Mint).

> El proyecto nació como `sec-tool`; por dentro se mantiene ese nombre
> en rutas como `~/.config/sec-tool` y en las unidades systemd.

## Qué hace `detector.py`

- Detecta líneas `Failed password` y `Failed publickey` de `sshd`
  (también usuarios inexistentes: `invalid user`).
- Agrupa por IP (IPv4 e IPv6), con los usuarios atacados y la primera y
  última vez que se vio cada IP.
- Acepta varios logs a la vez, incluidos los rotados `auth.log.1` y
  `auth.log.2.gz`.
- Genera alertas para las IPs que llegan al umbral (5 por defecto).
- Detecta accesos aceptados (`Accepted password/publickey`) y marca como
  `posibles_compromisos` los que llegan desde una IP que ya acumulaba
  fallos suficientes para alertar: la señal de que un ataque pudo tener
  éxito.
- Resume el contexto: líneas por fichero, programas que más escriben en el
  log y fallos de autenticación PAM (`authentication failure`), útil para
  detectar un servicio que llena el log aunque no haya ataques SSH.
- Detecta ráfagas: fallos concentrados en una ventana de tiempo
  (`--ventana-minutos`, 10 por defecto), al estilo fail2ban, y ataques
  distribuidos: 10 o más IPs distintas contra el mismo usuario dentro de
  la ventana, aunque ninguna supere el umbral por sí sola.
- `--permitidas ip1,ip2`: IPs conocidas que no generan alertas.
- Códigos de salida pensados para cron: `0` sin alertas, `1` con alertas,
  `2` error al leer el log.

## Probarlo sin sudo (log de ejemplo)

```bash
cd ~/sec-tool
python3 detector.py ejemplos/auth-ejemplo.log
```

En el ejemplo, `203.0.113.7` hace 6 intentos contra `admin`, `root` y
`antolin`, así que sale en `alerts` y el código de salida es `1`
(compruébalo con `echo $?` justo después).

## Usarlo con tu log real

```bash
sudo python3 detector.py
```

`/var/log/auth.log` solo lo puede leer root o el grupo `adm`, por eso el
`sudo`. Si el fichero no existe, lo más probable es que el servidor SSH
no esté instalado (`openssh-server`) o que no haya habido intentos: en
ese caso no hay nada que detectar todavía, y el programa te lo dice.

Opciones:

```bash
sudo python3 detector.py --umbral 3 --top 20
sudo python3 detector.py /var/log/auth.log*   # actual + rotados, en orden cronológico
sudo python3 detector.py --salida informe.json
python3 detector.py --help
```

Ejemplo de salida (recortada):

```json
{
  "timestamp": "2026-12-28T21:05:00+01:00",
  "total_failed": 9,
  "ips_distintas": 3,
  "alerts": [
    {
      "ip": "203.0.113.7",
      "intentos": 6,
      "usuarios": {"admin": 2, "root": 2, "antolin": 2},
      "primera_vez": "Dec 28 10:01:11",
      "ultima_vez": "Dec 28 10:01:26"
    }
  ]
}
```

> Las IPs del ejemplo (`203.0.113.0/24`, `198.51.100.0/24`, `2001:db8::/32`)
> son rangos reservados para documentación: no son equipos reales.

## Escáner de puertos (fase 2)

```bash
python3 escaner_puertos.py                 # tu propio equipo, puertos 1-1024
python3 escaner_puertos.py 192.168.1.1 --hasta 100
```

Escanea solo equipos tuyos o con autorización expresa de su dueño.

El escáner lee además el **banner** de cada puerto abierto —el saludo
del servicio, como `SSH-2.0-OpenSSH_9.6`— y, si el servicio calla, le
manda una petición HTTP mínima. `--sin-banner` lo desactiva. Escanea
solo equipos tuyos o con autorización expresa.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Ejecutarlo cada hora con cron (fase 2)

```cron
0 * * * * root /usr/bin/python3 /home/antolin/sec-tool/detector.py --salida /var/log/sec-tool-informe.json
```

(En `/etc/crontab` o con `sudo crontab -e`, porque leer `auth.log`
requiere privilegios.)

## Aviso por email sin repetir alertas (fase 3)

`notificador.py` lee el JSON de `detector.py` y envía un correo solo
cuando una IP supera el umbral por primera vez o sus intentos se duplican
desde el último aviso (escalada: 6 → 12 → 24…). Sin esa memoria, el cron
cada hora reenviaría la misma alerta mientras la IP siga en el log.

Probarlo sin enviar nada, con el log de ejemplo:

```bash
python3 detector.py ejemplos/auth-ejemplo.log --salida /tmp/informe.json
python3 notificador.py /tmp/informe.json --seco
```

El modo `--seco` muestra el correo tal cual saldría, sin enviarlo y sin
crear el fichero de estado. Para enviar de verdad, las credenciales van en
variables de entorno, nunca en el código ni en el repo (para Gmail hace
falta una *contraseña de aplicación* con la verificación en dos pasos
activada, no la contraseña de la cuenta):

```bash
export SEC_TOOL_SMTP_HOST=smtp.gmail.com
export SEC_TOOL_SMTP_USUARIO=tu-cuenta@gmail.com
export SEC_TOOL_SMTP_CLAVE='contraseña-de-aplicación'
export SEC_TOOL_DESTINO=tu-cuenta@gmail.com   # opcional
python3 notificador.py /tmp/informe.json
```

Si el envío falla, el estado no se actualiza y el siguiente cron reintenta:
ningún aviso se pierde en silencio. Cron completo cada hora, con las
variables en un fichero legible solo por root (`/etc/sec-tool.env`,
permisos 600) para no dejar la clave en el crontab:

```cron
0 * * * * . /etc/sec-tool.env; /usr/bin/python3 /home/antolin/sec-tool/detector.py --salida /var/log/sec-tool-informe.json; /usr/bin/python3 /home/antolin/sec-tool/notificador.py /var/log/sec-tool-informe.json --estado /var/log/sec-tool-estado.json
```

## Gráficas de actividad (fase 4)

`graficas.py` convierte el JSON de `detector.py` en un único HTML
autocontenido, sin JavaScript ni recursos externos, con gráficas de barras
SVG: intentos fallidos por hora, IPs con más intentos, usuarios más
atacados y programas que más escriben en el log, más la tabla de alertas.
Se hizo con SVG y la biblioteca estándar en vez de `matplotlib` para
mantener la promesa del proyecto: sin venv y sin instalar paquetes.

```bash
python3 detector.py ejemplos/auth-ejemplo.log --salida /tmp/informe.json
python3 graficas.py /tmp/informe.json --salida informe.html
xdg-open informe.html
```

El JSON incluye ahora `intentos_por_hora`, que alimenta la primera gráfica.

## Exportar a un SIEM: Wazuh / ELK (fase 5)

`exportador_siem.py` convierte las alertas del JSON en eventos tipo ECS
(`@timestamp`, `source.ip`, `sec_tool.intentos`…) con tres salidas, todo
con la biblioteca estándar, sin `requests`:

```bash
# 1) NDJSON para que lo recoja un agente de Wazuh o Filebeat
python3 exportador_siem.py /tmp/informe.json --salida /var/log/sec-tool.ndjson --estado /var/log/sec-tool-siem-estado.json

# 2) Syslog UDP a un colector (p. ej. el manager de Wazuh)
python3 exportador_siem.py /tmp/informe.json --formato syslog --syslog 192.168.1.10:514

# 3) Elasticsearch/OpenSearch por su API _bulk (clave por entorno)
export SEC_TOOL_ES_API_KEY='tu-clave'
python3 exportador_siem.py /tmp/informe.json --formato elasticsearch --url https://localhost:9200
```

Con `--estado` solo se exporta una IP la primera vez que supera el umbral
o cuando sus intentos se duplican, igual que el aviso por email: el cron
cada hora no inunda el SIEM. El estado solo se guarda si la salida tuvo
éxito. Con `--seco` ves los eventos sin enviar nada.

## Auditor de configuración SSH (curso, lección 3)

`auditor_ssh.py` puntúa tu `sshd_config` de 0 a 100 aplicando los valores
por defecto de OpenSSH cuando una directiva no aparece, y ordena los
hallazgos por gravedad: contraseña activa, root directo, falta de
`AllowUsers`, `MaxAuthTries` alto… Si no hay servidor SSH, lo dice y da
la puntuación máxima: sin puerta no hay ataque.

```bash
python3 auditor_ssh.py            # audita /etc/ssh/sshd_config
python3 auditor_ssh.py otra_ruta  # audita otro fichero
```

## Reglas de detección MITRE ATT&CK (curso, lección 5)

`reglas.py` convierte el informe del detector en detecciones con técnica
MITRE ATT&CK y severidad, ordenadas de mayor a menor urgencia:

| Regla | MITRE | Severidad |
|-------|-------|-----------|
| Acceso aceptado tras fallos | T1078 Valid Accounts | crítica |
| Ataque distribuido | T1110.004 Credential Stuffing | alta |
| Ráfaga en ventana | T1110.001 Password Guessing | media |
| Fuerza bruta lenta | T1110.001 Password Guessing | baja |

```bash
python3 detector.py /var/log/auth.log --salida informe.json
python3 reglas.py informe.json
```

## Bloqueo de IPs con ufw (curso, lección 6)

`bloqueador.py` lee las detecciones de `reglas.py` y propone bloquear
con ufw las IPs de severidad media o superior. Por defecto trabaja en
seco: muestra los comandos sin tocar el cortafuegos. `--aplicar` (con
sudo) los ejecuta y anota cada bloqueo con su caducidad (24 h por
defecto); `--limpiar-caducados` propone retirar los vencidos. Nunca
bloquea IPs privadas, de loopback o de la lista `--permitidas`.

```bash
python3 reglas.py informe.json > detecciones.json
python3 bloqueador.py detecciones.json            # en seco
sudo python3 bloqueador.py detecciones.json --aplicar
python3 bloqueador.py --limpiar-caducados
```

## Vigilante con systemd timer (curso, lección 7)

`vigilante.py` encadena detector y reglas en una pasada, guarda
`informe.json` y `detecciones.json` en `~/.local/state/sec-tool` y
resume en una línea para el journal. Las unidades de `systemd/` lo
ejecutan cada hora con `Persistent=true` —recupera pasadas perdidas al
arrancar— y mínimo privilegio (`NoNewPrivileges`, `ProtectSystem`).

```bash
python3 vigilante.py /var/log/auth.log
mkdir -p ~/.local/state/sec-tool
sudo cp systemd/sec-tool.service systemd/sec-tool.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now sec-tool.timer
systemctl list-timers sec-tool.timer
```

## Cortafuegos sin romper Docker (curso, lección 9)

Docker publica puertos con sus propias reglas NAT y se salta ufw: activar
ufw protege los procesos locales, pero no los contenedores. La cadena
`DOCKER-USER` es el hueco que Docker deja para reglas propias.

Receta usada en el portátil del autor (servicios accesibles desde la LAN
de casa, invisibles en cualquier otra red):

```bash
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow from 192.168.1.0/24 to any port 8000,8080 proto tcp
sudo ufw enable
# Y en /etc/ufw/after.rules, para el contenedor publicado en el 3000:
# *filter
# :DOCKER-USER - [0:0]
# -A DOCKER-USER -p tcp -m conntrack --ctorigdstport 3000 -s 192.168.1.0/24 -j RETURN
# -A DOCKER-USER -p tcp -m conntrack --ctorigdstport 3000 -j DROP
# -A DOCKER-USER -j RETURN
# COMMIT
sudo ufw reload
```

`--ctorigdstport` es la clave: en `DOCKER-USER` el destino ya es el
contenedor, pero conntrack recuerda el puerto original publicado.

## Vigilante con aviso por email (curso, lección 10)

`vigilante.py --notificar` encadena la pasada horaria con el notificador
de la fase 3: email solo de alertas nuevas o escaladas, con el estado en
`~/.local/state/sec-tool/avisos.json`. Las credenciales SMTP viven en
`~/.config/sec-tool/smtp.env` (permisos 600), nunca en el repo:

```bash
mkdir -p ~/.config/sec-tool
cat > ~/.config/sec-tool/smtp.env <<'EOF'
SEC_TOOL_SMTP_HOST=smtp.gmail.com
SEC_TOOL_SMTP_USUARIO=tu-cuenta@gmail.com
SEC_TOOL_SMTP_CLAVE=contraseña-de-aplicación
SEC_TOOL_DESTINO=tu-cuenta@gmail.com
EOF
chmod 600 ~/.config/sec-tool/smtp.env
python3 vigilante.py /var/log/auth.log --notificar --seco   # prueba en seco
```

La unidad systemd carga ese archivo con `EnvironmentFile` y ejecuta el
vigilante con `--notificar`. Si el envío falla, la pasada no se tumba y
el estado no se actualiza: la siguiente hora reintenta.

## Auditor web de cabeceras (curso 2, lección 1)

`auditor_web.py` puntúa de 0 a 100 las cabeceras de seguridad de un
servicio web propio: CSP, `nosniff`, anti-iframe, Referrer-Policy,
Permissions-Policy, HSTS con HTTPS y Cache-Control, y avisa si
`Server` revela la versión.

```bash
python3 auditor_web.py http://127.0.0.1:3000
python3 auditor_web.py https://tu-servicio --json
```

## Auditor de autenticación (curso 2, lección 2)

`auditor_auth.py` comprueba qué expone un servicio web propio sin
credenciales: documentación de API abierta, ficheros sensibles
(`/.env`, `/.git/config`) y banderas de las cookies de sesión
(`HttpOnly`, `SameSite`, `Secure` con HTTPS).

```bash
python3 auditor_auth.py http://127.0.0.1:8000
```

## HTTPS en la LAN con Caddy (curso 2, lección 3)

`proxy/` trae un Caddy en Docker como puerta HTTPS delante de
Open WebUI: certificado interno, cabeceras de seguridad de la
lección 1 y HSTS. Los auditores aceptan `--inseguro` para el
certificado autofirmado de la LAN.

```bash
cd proxy && docker compose up -d
python3 ../auditor_web.py https://casa.local:8443 --inseguro
```

Recuerda la lección 9: Docker se salta ufw, así que el puerto 8443
necesita su regla en la cadena `DOCKER-USER` para quedar solo en la LAN.

## Auditor de secretos (curso 2, lección 4)

`auditor_secretos.py` busca claves privadas, tokens y contraseñas en
ficheros y directorios, también con nombres en español como
`SEC_TOOL_SMTP_CLAVE`, y avisa si el fichero es legible por todos.
Nunca imprime el valor. Leer secretos de variables de entorno no se
marca: es la práctica correcta.

También escanea el historial completo de Git: borrar un secreto del
fichero actual no basta si quedó en un commit anterior, y en ese caso
la credencial debe revocarse o rotarse. Y comprueba que la
configuración sensible tenga permisos 600 (700 en directorios).

```bash
python3 auditor_secretos.py ~/sec-tool-github ~/.config/sec-tool
python3 auditor_secretos.py --historial-git ~/sec-tool-github
python3 auditor_secretos.py --permisos ~/.config/sec-tool ~/.ssh
python3 auditor_secretos.py . --historial-git . \
    --permisos ~/.config/sec-tool ~/.ssh --html informe-credenciales.html
xdg-open informe-credenciales.html   # panel gráfico en el navegador
```

## Auditor de actualizaciones (curso 2, lección 5)

`auditor_actualizaciones.py` revisa tus imágenes Docker: avisa de
etiquetas `latest` sin fijar y de imágenes viejas con parches
probables pendientes. No actualiza nada por su cuenta.

```bash
python3 auditor_actualizaciones.py --dias 90
```

## Caso real: 7 millones de líneas y ningún ataque

La primera ejecución sobre un portátil Linux Mint real analizó 7.047.205
líneas entre `auth.log` y sus rotados: **0 intentos SSH fallidos**, pero
`auth.log.1` ocupaba 1,1 GB con 7.043.302 líneas, frente a unas 1.000 por
semana en los demás rotados.

El resumen por programas señaló a `systemd-logind` con 7.042.601 líneas.
El mensaje repetido era un bucle de suspensión fallida: «Suspending...»
3.516.334 veces, fallando siempre por `Unit nvidia-resume.service not
found`. La causa eran cuatro enlaces rotos en
`/etc/systemd/system/systemd-suspend.service.requires/` y
`systemd-hibernate.service.requires/`, restos de un driver NVIDIA ya
desinstalado: systemd se negaba a suspender y logind lo reintentaba sin
parar con la tapa cerrada.

Arreglo: borrar los enlaces rotos, `systemctl daemon-reload`, verificar
que `systemctl show systemd-suspend.service -p Requires` ya no menciona
NVIDIA y probar `systemctl suspend`. Tras el arreglo, el log volvió a
cientos de líneas y la suspensión funcionó a la primera.

Moraleja: un analizador de logs no solo caza atacantes; también caza al
propio sistema cuando entra en bucle.

## Evolución del proyecto

| Fase | Añades | Librería |
|------|--------|----------|
| 1 | JSON + umbral | `re`, `json`, `argparse` |
| 2 | Monitor con cron + escáner de puertos | `socket`, `concurrent.futures` |
| 3 | Notificación por email sin repetir alertas ✅ | `smtplib` |
| 4 | Gráficas de actividad en HTML/SVG ✅ | biblioteca estándar (sin `matplotlib`) |
| 5 | Envío a Wazuh/ELK (NDJSON, syslog, _bulk) ✅ | biblioteca estándar (sin `requests`) |
| Curso 1 | Accesos aceptados y posibles compromisos ✅ | `re` |
| Curso 2 | Ventana temporal, ataque distribuido y lista blanca ✅ | `datetime` |
| Curso 3 | Auditor de configuración SSH ✅ | `re`, `json` |
| Curso 4 | Banner grabbing en el escáner ✅ | `socket` |
| Curso 5 | Reglas de detección MITRE ATT&CK ✅ | `json` |
| Curso 6 | Bloqueo de IPs con ufw en seco ✅ | `subprocess`, `ipaddress` |
| Curso 7 | Vigilante con systemd timer ✅ | `pathlib`, systemd |
| Curso 9 | ufw activo sin romper Docker ✅ | ufw, `DOCKER-USER` |
| Curso 10 | Vigilante con aviso por email ✅ | `smtplib`, systemd |
| Curso 2.1 | Auditor web de cabeceras ✅ | `urllib` |
| Curso 2.2 | Auditor de autenticación ✅ | `urllib` |
| Curso 2.3 | HTTPS en la LAN con Caddy ✅ | Caddy, TLS |
| Curso 2.4 | Auditor de secretos ✅ | regex, permisos |
| Extra | Credenciales: historial Git y permisos ✅ | git log, 600/700 |
| Curso 2.5 | Auditor de actualizaciones ✅ | Docker |

## Estructura

```
sec-tool/
├── detector.py              # analizador de logs SSH
├── notificador.py           # aviso por email sin repetir alertas
├── graficas.py              # informe HTML con gráficas SVG
├── exportador_siem.py       # eventos ECS para Wazuh/ELK
├── auditor_ssh.py           # puntuación y hallazgos de sshd_config
├── reglas.py                # detecciones MITRE ATT&CK con severidad
├── bloqueador.py            # bloqueo ufw en seco, con caducidad
├── vigilante.py             # pasada completa para systemd timer
├── auditor_web.py           # cabeceras de seguridad HTTP
├── systemd/                 # sec-tool.service y sec-tool.timer
├── escaner_puertos.py       # escáner TCP con hilos
├── ejemplos/
│   └── auth-ejemplo.log     # log ficticio para probar sin sudo
├── tests/
│   ├── test_detector.py
│   ├── test_notificador.py
│   ├── test_graficas.py
│   ├── test_exportador_siem.py
│   ├── test_auditor_ssh.py
│   ├── test_reglas.py
│   ├── test_bloqueador.py
│   └── test_vigilante.py
└── .github/workflows/
    └── tests.yml            # CI: tests en cada push
```

## Licencia

MIT. Ver [LICENSE](LICENSE).
