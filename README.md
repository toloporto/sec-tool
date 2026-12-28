# sec-tool — Analizador de logs + alertas SSH

[![Tests](https://github.com/toloporto/sec-tool/actions/workflows/tests.yml/badge.svg)](https://github.com/toloporto/sec-tool/actions/workflows/tests.yml)

Primer proyecto de ciberdefensa en Linux Mint: lee `/var/log/auth.log`,
cuenta los intentos de login SSH fallidos por IP, alerta si una IP supera
un umbral y exporta el informe en JSON, listo para integrar con un SIEM.

Enseña Python, expresiones regulares, parsing de logs y detección básica.
Solo usa la biblioteca estándar: **no necesita venv ni instalar paquetes**
(Python 3 ya viene en Linux Mint).

## Qué hace `detector.py`

- Detecta líneas `Failed password` y `Failed publickey` de `sshd`
  (también usuarios inexistentes: `invalid user`).
- Agrupa por IP (IPv4 e IPv6), con los usuarios atacados y la primera y
  última vez que se vio cada IP.
- Acepta varios logs a la vez, incluidos los rotados `auth.log.1` y
  `auth.log.2.gz`.
- Genera alertas para las IPs que llegan al umbral (5 por defecto).
- Resume el contexto: líneas por fichero, programas que más escriben en el
  log y fallos de autenticación PAM (`authentication failure`), útil para
  detectar un servicio que llena el log aunque no haya ataques SSH.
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
| 3 | Notificación por email | `smtplib` |
| 4 | Gráficas de actividad | `matplotlib` |
| 5 | Envío a Wazuh/ELK | `requests` |

## Estructura

```
sec-tool/
├── detector.py              # analizador de logs SSH
├── escaner_puertos.py       # escáner TCP con hilos
├── ejemplos/
│   └── auth-ejemplo.log     # log ficticio para probar sin sudo
├── tests/
│   └── test_detector.py
└── .github/workflows/
    └── tests.yml            # CI: tests en cada push
```

## Licencia

MIT. Ver [LICENSE](LICENSE).
