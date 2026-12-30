import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import auditor_ssh


class TestAuditor(unittest.TestCase):
    def test_sin_servidor_puntuacion_maxima(self):
        informe = auditor_ssh.auditar(None)
        self.assertEqual(informe["estado"], "sin_servidor")
        self.assertEqual(informe["puntuacion"], 100)

    def test_config_por_defecto_alerta_contrasena(self):
        # Fichero vacío = todo valores por defecto de OpenSSH.
        informe = auditor_ssh.auditar("")
        directivas = {h["directiva"] for h in informe["hallazgos"]}
        self.assertIn("PasswordAuthentication", directivas)
        self.assertIn("AllowUsers", directivas)
        self.assertLess(informe["puntuacion"], 100)

    def test_config_endurecida_sin_hallazgos_graves(self):
        texto = """Port 2222
PermitRootLogin no
PasswordAuthentication no
PubkeyAuthentication yes
AllowUsers antolin
MaxAuthTries 3
X11Forwarding no
"""
        informe = auditor_ssh.auditar(texto)
        self.assertEqual(informe["puntuacion"], 100)
        self.assertEqual(informe["hallazgos"], [])

    def test_root_con_contrasena_es_grave(self):
        informe = auditor_ssh.auditar("PermitRootLogin yes\n")
        graves = [h for h in informe["hallazgos"] if h["gravedad"] == "alta"]
        self.assertTrue(any(h["directiva"] == "PermitRootLogin" for h in graves))

    def test_gana_primer_valor_y_match_no_es_global(self):
        texto = ("PasswordAuthentication no\n"
                 "PasswordAuthentication yes\n"
                 "Match User invitado\n"
                 "  PasswordAuthentication yes\n")
        config = auditor_ssh.leer_config(texto)
        self.assertEqual(config["passwordauthentication"], "no")
