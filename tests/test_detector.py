import gzip
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import detector
import escaner_puertos

EJEMPLO = Path(__file__).resolve().parent.parent / "ejemplos" / "auth-ejemplo.log"


class TestDetector(unittest.TestCase):
    def test_ejemplo_cuenta_y_alerta(self):
        informe = detector.analizar([EJEMPLO], umbral=5, top=10)
        self.assertEqual(informe["total_failed"], 9)
        self.assertEqual(informe["ips_distintas"], 3)
        self.assertEqual(len(informe["alerts"]), 1)
        alerta = informe["alerts"][0]
        self.assertEqual(alerta["ip"], "203.0.113.7")
        self.assertEqual(alerta["intentos"], 6)
        self.assertEqual(alerta["usuarios"], {"admin": 2, "root": 2, "antolin": 2})
        self.assertEqual(alerta["primera_vez"], "Dec 28 10:01:11")
        self.assertEqual(alerta["ultima_vez"], "Dec 28 10:01:26")

    def test_programas_y_lineas_por_log(self):
        informe = detector.analizar([EJEMPLO], umbral=5, top=10)
        self.assertEqual(informe["programas"], {"sshd": 10, "sudo": 1})
        self.assertEqual(informe["lineas_por_log"], {str(EJEMPLO): 11})
        self.assertEqual(informe["fallos_autenticacion_pam"], 0)

    def test_fallos_pam(self):
        with tempfile.TemporaryDirectory() as tmp:
            ruta = Path(tmp) / "auth.log"
            ruta.write_text(
                "Dec 28 10:00:00 equipo sudo: pam_unix(sudo:auth): "
                "authentication failure; logname=antolin uid=1000\n",
                encoding="utf-8",
            )
            informe = detector.analizar([ruta], umbral=5, top=10)
        self.assertEqual(informe["fallos_autenticacion_pam"], 1)
        self.assertEqual(informe["programas"], {"sudo": 1})

    def test_umbral_alto_sin_alertas(self):
        informe = detector.analizar([EJEMPLO], umbral=100, top=10)
        self.assertEqual(informe["alerts"], [])

    def test_log_comprimido_gz(self):
        with tempfile.TemporaryDirectory() as tmp:
            ruta = Path(tmp) / "auth.log.2.gz"
            with gzip.open(ruta, "wt", encoding="utf-8") as f:
                f.write(EJEMPLO.read_text(encoding="utf-8"))
            informe = detector.analizar([ruta], umbral=5, top=10)
        self.assertEqual(informe["total_failed"], 9)

    def test_rotados_en_orden_cronologico(self):
        # Como «auth.log*»: primero el actual, luego el rotado más antiguo.
        linea = ("{fecha} equipo sshd[1]: Failed password for antolin "
                 "from 203.0.113.7 port 51234 ssh2\n")
        with tempfile.TemporaryDirectory() as tmp:
            actual = Path(tmp) / "auth.log"
            rotado = Path(tmp) / "auth.log.1"
            actual.write_text(linea.format(fecha="Dec 28 10:00:00"), encoding="utf-8")
            rotado.write_text(linea.format(fecha="Dec 21 09:00:00"), encoding="utf-8")
            os.utime(rotado, (1_000_000, 1_000_000))
            os.utime(actual, (2_000_000, 2_000_000))
            informe = detector.analizar([actual, rotado], umbral=5, top=10)
        detalle = informe["top_ips"][0]
        self.assertEqual(detalle["primera_vez"], "Dec 21 09:00:00")
        self.assertEqual(detalle["ultima_vez"], "Dec 28 10:00:00")

    def test_codigo_salida_con_alerta(self):
        self.assertEqual(detector.main([str(EJEMPLO)]), 1)

    def test_codigo_salida_log_inexistente(self):
        self.assertEqual(detector.main(["/no/existe/auth.log"]), 2)


class TestEscaner(unittest.TestCase):
    def test_puerto_cerrado(self):
        # Puerto alto de localhost: normalmente cerrado en un equipo de pruebas.
        self.assertFalse(escaner_puertos.probe("127.0.0.1", 59999, timeout=0.5))


if __name__ == "__main__":
    unittest.main()


class TestAceptados(unittest.TestCase):
    def _informe(self, lineas, umbral=3):
        with tempfile.TemporaryDirectory() as d:
            ruta = Path(d) / "auth.log"
            ruta.write_text("\n".join(lineas) + "\n", encoding="utf-8")
            return detector.analizar([ruta], umbral=umbral, top=10)

    def test_aceptado_tras_fallos_es_posible_compromiso(self):
        fallo = ("Dec 28 10:0{i}:00 equipo sshd[1]: Failed password for "
                 "antolin from 203.0.113.7 port 5000{i} ssh2")
        lineas = [fallo.format(i=i) for i in range(3)]
        lineas.append("Dec 28 10:05:00 equipo sshd[1]: Accepted password "
                      "for antolin from 203.0.113.7 port 50009 ssh2")
        informe = self._informe(lineas)
        self.assertEqual(informe["total_aceptados"], 1)
        self.assertEqual(len(informe["posibles_compromisos"]), 1)
        self.assertEqual(informe["posibles_compromisos"][0]["intentos_previos"], 3)

    def test_aceptado_sin_fallos_previos_no_es_compromiso(self):
        lineas = ["Dec 28 10:05:00 equipo sshd[1]: Accepted publickey "
                  "for antolin from 192.0.2.10 port 50009 ssh2"]
        informe = self._informe(lineas)
        self.assertEqual(informe["total_aceptados"], 1)
        self.assertEqual(informe["posibles_compromisos"], [])


class TestVentanaYDistribuido(unittest.TestCase):
    def _informe(self, lineas, **kw):
        with tempfile.TemporaryDirectory() as d:
            ruta = Path(d) / "auth.log"
            ruta.write_text("\n".join(lineas) + "\n", encoding="utf-8")
            return detector.analizar([ruta], umbral=5, top=10, **kw)

    def test_rafaga_en_ventana(self):
        lineas = [f"Dec 28 10:00:{i:02d} eq sshd[1]: Failed password for "
                  f"antolin from 203.0.113.7 port {50000+i} ssh2"
                  for i in range(6)]
        informe = self._informe(lineas)
        self.assertEqual(len(informe["rafagas"]), 1)
        self.assertEqual(informe["rafagas"][0]["fallos_en_ventana"], 6)

    def test_goteo_no_es_rafaga(self):
        lineas = [f"Dec 28 {10+h}:00:00 eq sshd[1]: Failed password for "
                  f"antolin from 198.51.100.9 port {51000+h} ssh2"
                  for h in range(6)]
        informe = self._informe(lineas)
        self.assertEqual(informe["rafagas"], [])
        self.assertEqual(len(informe["alerts"]), 1)  # total sí supera umbral

    def test_ataque_distribuido(self):
        lineas = []
        for n in range(12):
            lineas.append(f"Dec 28 16:00:00 eq sshd[1]: Failed password for "
                          f"root from 192.0.2.{n+1} port {52000+n} ssh2")
        informe = self._informe(lineas)
        self.assertEqual(informe["alerts"], [])
        self.assertEqual(len(informe["ataques_distribuidos"]), 1)
        self.assertEqual(
            informe["ataques_distribuidos"][0]["ips_distintas_en_ventana"], 12)

    def test_ip_permitida_no_alerta(self):
        lineas = [f"Dec 28 10:00:{i:02d} eq sshd[1]: Failed password for "
                  f"antolin from 203.0.113.7 port {50000+i} ssh2"
                  for i in range(6)]
        informe = self._informe(lineas, permitidas={"203.0.113.7"})
        self.assertEqual(informe["alerts"], [])
        self.assertEqual(informe["rafagas"], [])
        self.assertEqual(informe["total_failed"], 6)


class TestBanner(unittest.TestCase):
    def _servidor(self, saludo: bytes):
        import socket as _socket
        import threading
        servidor = _socket.socket()
        servidor.setsockopt(_socket.SOL_SOCKET, _socket.SO_REUSEADDR, 1)
        servidor.bind(("127.0.0.1", 0))
        servidor.listen(1)
        puerto = servidor.getsockname()[1]

        def atender():
            conexion, _ = servidor.accept()
            with conexion:
                if saludo:
                    conexion.sendall(saludo)
                else:
                    conexion.recv(256)
                    conexion.sendall(b"HTTP/1.0 200 OK\r\n\r\n")
            servidor.close()

        threading.Thread(target=atender, daemon=True).start()
        return puerto

    def test_banner_que_habla_primero(self):
        puerto = self._servidor(b"SSH-2.0-OpenSSH_9.6\r\n")
        self.assertEqual(
            escaner_puertos.leer_banner("127.0.0.1", puerto, 2.0),
            "SSH-2.0-OpenSSH_9.6")

    def test_banner_http_tras_peticion(self):
        puerto = self._servidor(b"")
        banner = escaner_puertos.leer_banner("127.0.0.1", puerto, 2.0)
        self.assertIn("HTTP/1.0 200", banner)

    def test_puerto_cerrado_sin_banner(self):
        self.assertIsNone(escaner_puertos.leer_banner("127.0.0.1", 1, 0.5))
