import os
import subprocess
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

    def test_detecta_nombres_en_espanol(self):
        # El punto ciego real: SEC_TOOL_SMTP_CLAVE no se marcaba.
        texto = "SEC_TOOL_SMTP_CLAVE" + "=valor-real-123456\n"
        self.assertTrue(auditor_secretos.escanear_texto(texto))
        self.assertEqual(auditor_secretos.escanear_texto(
            "SMTP_CLAVE=tu_clave_aqui\n"), [])

    def test_historial_recuerda_lo_borrado(self):
        with tempfile.TemporaryDirectory() as tmp:
            def git(*a):
                subprocess.run(["git", "-C", tmp, *a], check=True,
                               capture_output=True)
            git("init", "-q")
            git("config", "user.email", "t@t.t")
            git("config", "user.name", "t")
            secreto = Path(tmp) / ".env"
            secreto.write_text("SMTP_CLAVE" + "=valor-real-123456\n")
            git("add", ".env"); git("commit", "-qm", "ups")
            secreto.unlink()
            git("add", "-A"); git("commit", "-qm", "borrado")
            hallazgos = auditor_secretos.escanear_historial_git(Path(tmp))
            self.assertTrue(hallazgos)
            self.assertNotIn("valor-real", str(hallazgos))

    def test_permisos_600_y_700(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp) / "config"; d.mkdir()
            f = d / "smtp.env"; f.write_text("x=1\n")
            os.chmod(d, 0o755); os.chmod(f, 0o644)
            self.assertEqual(len(auditor_secretos.revisar_permisos([d])), 2)
            os.chmod(d, 0o700); os.chmod(f, 0o600)
            self.assertEqual(auditor_secretos.revisar_permisos([d]), [])

    def test_panel_html_sin_valores(self):
        limpio = auditor_secretos.generar_html([])
        self.assertIn("Sin secretos", limpio)
        sucio = auditor_secretos.generar_html([{
            "gravedad": "alta", "origen": "historial-git",
            "fichero": ".env", "tipo": "credencial en configuración"}])
        self.assertIn("historial-git", sucio)
        self.assertIn("<svg", sucio)
        self.assertNotIn("valor-real", sucio)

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
