import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import auditor_auth


class TestAuditorAuth(unittest.TestCase):
    def test_env_abierto_es_critico(self):
        h = auditor_auth.evaluar({"/.env": 200}, [])
        self.assertEqual(h[0]["gravedad"], "critica")

    def test_docs_abiertas_media(self):
        h = auditor_auth.evaluar({"/docs": 200, "/openapi.json": 404}, [])
        self.assertEqual(len(h), 1)
        self.assertEqual(h[0]["gravedad"], "media")

    def test_cookie_sin_banderas(self):
        h = auditor_auth.evaluar({}, ["sesion=abc; Path=/"], es_https=True)
        detalles = " ".join(x["detalle"] for x in h)
        self.assertIn("HttpOnly", detalles)
        self.assertIn("SameSite", detalles)
        self.assertIn("Secure", detalles)

    def test_todo_cerrado_sin_hallazgos(self):
        estados = {r: 404 for r in auditor_auth.RUTAS}
        self.assertEqual(auditor_auth.evaluar(estados, []), [])


class TestFalsosPositivosSPA(unittest.TestCase):
    def test_index_spa_no_es_env(self):
        estados = {"/.env": 200, "/.git/config": 200}
        cuerpos = {r: "<!doctype html><html><title>Open WebUI</title>"
                   for r in estados}
        self.assertEqual(auditor_auth.evaluar(estados, [], cuerpos=cuerpos), [])

    def test_env_real_si_es_critico(self):
        h = auditor_auth.evaluar({"/.env": 200}, [],
                                 cuerpos={"/.env": "CLAVE=secreto\n"})
        self.assertEqual(h[0]["gravedad"], "critica")

    def test_index_con_iguales_no_es_env(self):
        cuerpo = '<!doctype html>\n<html lang="en">\n<meta name="x" content="a=b">'
        h = auditor_auth.evaluar({"/.env": 200}, [], cuerpos={"/.env": cuerpo})
        self.assertEqual(h, [])
