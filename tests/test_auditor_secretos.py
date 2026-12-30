import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import auditor_secretos


class TestSecretos(unittest.TestCase):
    def test_detecta_clave_privada_y_token(self):
        texto = "-----BEGIN " + "OPENSSH PRIVATE KEY-----\n"
        self.assertEqual(auditor_secretos.escanear_texto(texto)[0]["gravedad"], "crítica")
        texto = "token = ghp_" + "a" * 30
        self.assertTrue(auditor_secretos.escanear_texto(texto))

    def test_texto_limpio_sin_hallazgos(self):
        self.assertEqual(auditor_secretos.escanear_texto("hola mundo"), [])

    def test_avisa_si_legible_por_todos(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / ".env"
            f.write_text("API_" + "KEY=supersecreta123\n")
            os.chmod(f, 0o644)
            r = auditor_secretos.escanear_ruta(Path(tmp))
            self.assertTrue(r and r[0]["legible_por_todos"])
            os.chmod(f, 0o600)
            r = auditor_secretos.escanear_ruta(Path(tmp))
            self.assertFalse(r[0]["legible_por_todos"])


if __name__ == "__main__":
    unittest.main()
