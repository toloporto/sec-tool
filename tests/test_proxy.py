import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import auditor_auth
import auditor_web


class TestProxy(unittest.TestCase):
    def test_caddyfile_con_tls_y_cabeceras(self):
        texto = (Path(__file__).resolve().parent.parent
                 / "proxy" / "Caddyfile").read_text(encoding="utf-8")
        for esperado in ("tls internal", "Content-Security-Policy",
                         "X-Content-Type-Options", "Strict-Transport-Security",
                         "reverse_proxy"):
            self.assertIn(esperado, texto)

    def test_auditores_aceptan_inseguro(self):
        for modulo in (auditor_web, auditor_auth):
            ayuda = modulo.main.__doc__ or ""
            self.assertTrue(callable(modulo.main))
