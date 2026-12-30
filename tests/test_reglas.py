import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import reglas


class TestReglas(unittest.TestCase):
    def test_compromiso_es_t1078_critica(self):
        informe = {"posibles_compromisos": [{
            "ip": "203.0.113.7", "usuario": "antolin",
            "intentos_previos": 6}]}
        detecciones = reglas.detectar(informe)
        self.assertEqual(detecciones[0]["mitre"], "T1078")
        self.assertEqual(detecciones[0]["severidad"], "critica")

    def test_distribuido_es_t1110_004_alta(self):
        informe = {"ataques_distribuidos": [{
            "usuario": "root", "ips_distintas_en_ventana": 50,
            "ventana_minutos": 10}]}
        detecciones = reglas.detectar(informe)
        self.assertEqual(detecciones[0]["mitre"], "T1110.004")
        self.assertEqual(detecciones[0]["severidad"], "alta")

    def test_rafaga_media_y_no_duplica_alerta(self):
        informe = {
            "rafagas": [{"ip": "203.0.113.7", "fallos_en_ventana": 20,
                         "ventana_minutos": 10}],
            "alerts": [{"ip": "203.0.113.7", "intentos": 20}],
        }
        detecciones = reglas.detectar(informe)
        self.assertEqual(len(detecciones), 1)
        self.assertEqual(detecciones[0]["severidad"], "media")

    def test_goteo_es_baja_y_orden_por_severidad(self):
        informe = {
            "alerts": [{"ip": "198.51.100.9", "intentos": 6}],
            "posibles_compromisos": [{
                "ip": "203.0.113.7", "usuario": "antolin",
                "intentos_previos": 6}],
        }
        detecciones = reglas.detectar(informe)
        self.assertEqual([d["severidad"] for d in detecciones],
                         ["critica", "baja"])

    def test_informe_vacio_sin_detecciones(self):
        self.assertEqual(reglas.detectar({}), [])
