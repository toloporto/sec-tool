import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import auditor_web


class TestAuditorWeb(unittest.TestCase):
    def test_sin_cabeceras_puntuacion_baja_y_csp_alta(self):
        r = auditor_web.auditar_cabeceras({"server": "uvicorn"})
        self.assertEqual(r["hallazgos"][0]["cabecera"], "content-security-policy")
        self.assertEqual(r["hallazgos"][0]["gravedad"], "alta")
        self.assertLess(r["puntuacion"], 50)

    def test_cabeceras_completas_100(self):
        cabeceras = {nombre: "x" for nombre in auditor_web.REGLAS}
        r = auditor_web.auditar_cabeceras(cabeceras, es_https=True)
        self.assertEqual(r["puntuacion"], 100)
        self.assertEqual(r["hallazgos"], [])

    def test_hsts_no_exige_en_http(self):
        cabeceras = {n: "x" for n in auditor_web.REGLAS
                     if n != "strict-transport-security"}
        r = auditor_web.auditar_cabeceras(cabeceras, es_https=False)
        self.assertEqual(r["puntuacion"], 100)

    def test_server_con_version_resta(self):
        cabeceras = {nombre: "x" for nombre in auditor_web.REGLAS}
        cabeceras["server"] = "nginx/1.24.0"
        r = auditor_web.auditar_cabeceras(cabeceras, es_https=True)
        self.assertEqual(r["puntuacion"], 95)
