"""Tests de graficas.py: SVG, HTML autocontenido y códigos de salida."""

import json
import tempfile
import unittest
from pathlib import Path

import graficas
from detector import analizar

RAIZ = Path(__file__).resolve().parent.parent
EJEMPLO = RAIZ / "ejemplos" / "auth-ejemplo.log"


class TestGraficas(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.informe = analizar([EJEMPLO], umbral=5, top=10)

    def test_intentos_por_hora(self):
        # El ejemplo concentra los 9 intentos en la hora 10.
        self.assertEqual(self.informe["intentos_por_hora"], {"10": 9})

    def test_barras_svg_escala_al_maximo(self):
        svg = graficas.barras_svg([("a", 10), ("b", 5)])
        self.assertIn('width="420"', svg)   # la barra mayor usa todo el ancho
        self.assertIn('width="210"', svg)   # la mitad de intentos, mitad de barra

    def test_barras_sin_datos(self):
        self.assertIn("Sin datos", graficas.barras_svg([]))

    def test_html_contiene_graficas_y_alerta(self):
        pagina = graficas.generar_html(self.informe)
        self.assertIn("203.0.113.7", pagina)
        self.assertIn("Intentos fallidos por hora", pagina)
        self.assertGreaterEqual(pagina.count("<svg"), 4)
        self.assertNotIn("<script", pagina)  # autocontenido, sin JavaScript

    def test_html_escapa_etiquetas(self):
        informe = dict(self.informe)
        informe["programas"] = {"<b>malo</b>": 3}
        pagina = graficas.generar_html(informe)
        self.assertNotIn("<b>malo</b>", pagina)
        self.assertIn("&lt;b&gt;malo&lt;/b&gt;", pagina)

    def test_usuarios_atacados_suma_ips(self):
        usuarios = dict(graficas.usuarios_atacados(self.informe))
        self.assertEqual(usuarios["antolin"], 5)  # 2 + 2 + 1 entre las tres IPs

    def test_main_genera_html(self):
        with tempfile.TemporaryDirectory() as tmp:
            entrada = Path(tmp) / "informe.json"
            salida = Path(tmp) / "informe.html"
            entrada.write_text(json.dumps(self.informe), encoding="utf-8")
            self.assertEqual(graficas.main([str(entrada), "--salida", str(salida)]), 0)
            self.assertIn("sec-tool", salida.read_text(encoding="utf-8"))

    def test_main_informe_inexistente_devuelve_2(self):
        self.assertEqual(graficas.main(["/no/existe/informe.json"]), 2)


if __name__ == "__main__":
    unittest.main()
