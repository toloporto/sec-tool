import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import vigilante


class TestVigilante(unittest.TestCase):
    def test_pasada_guarda_informe_y_detecciones(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            log = base / "auth.log"
            lineas = [f"Dec 28 10:00:{i:02d} eq sshd[1]: Failed password "
                      f"for antolin from 203.0.113.7 port {50000+i} ssh2"
                      for i in range(6)]
            log.write_text("\n".join(lineas) + "\n", encoding="utf-8")
            salida = base / "estado"
            resultado = vigilante.pasada([log], salida)
            self.assertTrue((salida / "informe.json").exists())
            detecciones = json.loads(
                (salida / "detecciones.json").read_text(encoding="utf-8"))
            self.assertEqual(detecciones[0]["mitre"], "T1110.001")
            self.assertIn("T1110.001", vigilante.resumen(resultado))

    def test_pasada_sin_ataques_resumen_tranquilo(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            log = base / "auth.log"
            log.write_text("Dec 28 10:00:00 eq CRON[1]: session opened\n",
                           encoding="utf-8")
            resultado = vigilante.pasada([log], base / "estado")
            self.assertEqual(resultado["detecciones"], [])
            self.assertIn("sin detecciones", vigilante.resumen(resultado))

    def test_unidades_systemd_endurecidas(self):
        base = Path(__file__).resolve().parent.parent / "systemd"
        servicio = (base / "sec-tool.service").read_text(encoding="utf-8")
        timer = (base / "sec-tool.timer").read_text(encoding="utf-8")
        self.assertIn("NoNewPrivileges=true", servicio)
        self.assertIn("ProtectSystem=strict", servicio)
        self.assertIn("Persistent=true", timer)


class TestNotificar(unittest.TestCase):
    def _resultado(self):
        return {"informe": {"alerts": [{"ip": "203.0.113.7", "intentos": 6,
                                        "usuarios": {"root": 6}}],
                            "timestamp": "2026-12-30T13:00:00"},
                "detecciones": []}

    def test_seco_no_envia_ni_crea_estado(self):
        with tempfile.TemporaryDirectory() as d:
            salida = Path(d)
            texto = vigilante.notificar(self._resultado(), salida, seco=True)
            self.assertIn("--seco", texto)
            self.assertFalse((salida / "avisos.json").exists())

    def test_envio_actualiza_estado_y_deduplica(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as d:
            salida = Path(d)
            with patch.object(vigilante.notificador, "enviar") as enviar:
                vigilante.notificar(self._resultado(), salida)
                enviar.assert_called_once()
                texto = vigilante.notificar(self._resultado(), salida)
            self.assertIn("Sin alertas nuevas", texto)
