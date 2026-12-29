"""Tests del notificador: deduplicación, escalada y modo seco."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import notificador


def informe(alerts, timestamp="2026-12-29T09:00:00+01:00"):
    return {
        "timestamp": timestamp,
        "total_failed": sum(a["intentos"] for a in alerts),
        "ips_distintas": len(alerts),
        "alerts": alerts,
    }


def alerta(ip, intentos):
    return {
        "ip": ip,
        "intentos": intentos,
        "usuarios": {"admin": intentos},
        "primera_vez": "Dec 29 08:01:11",
        "ultima_vez": "Dec 29 08:59:11",
    }


class TestAlertasNuevas(unittest.TestCase):
    def test_ip_nunca_avisada_es_nueva(self):
        nuevas = notificador.alertas_nuevas(
            informe([alerta("203.0.113.7", 6)]), {}
        )
        self.assertEqual(len(nuevas), 1)
        self.assertEqual(nuevas[0]["motivo"], "nueva")

    def test_misma_ip_mismos_intentos_no_reavisa(self):
        estado = {"avisadas": {"203.0.113.7": {"intentos": 6}}}
        nuevas = notificador.alertas_nuevas(
            informe([alerta("203.0.113.7", 6)]), estado
        )
        self.assertEqual(nuevas, [])

    def test_crecimiento_pequeno_no_reavisa(self):
        estado = {"avisadas": {"203.0.113.7": {"intentos": 6}}}
        nuevas = notificador.alertas_nuevas(
            informe([alerta("203.0.113.7", 11)]), estado
        )
        self.assertEqual(nuevas, [])

    def test_intentos_duplicados_es_escalada(self):
        estado = {"avisadas": {"203.0.113.7": {"intentos": 6}}}
        nuevas = notificador.alertas_nuevas(
            informe([alerta("203.0.113.7", 12)]), estado
        )
        self.assertEqual(len(nuevas), 1)
        self.assertEqual(nuevas[0]["motivo"], "escalada")
        self.assertEqual(nuevas[0]["intentos_anteriores"], 6)

    def test_sin_alertas_no_hay_nada(self):
        self.assertEqual(notificador.alertas_nuevas(informe([]), {}), [])


class TestCorreoYEstado(unittest.TestCase):
    def test_correo_incluye_ip_y_motivo(self):
        inf = informe([alerta("203.0.113.7", 12)])
        nuevas = notificador.alertas_nuevas(
            inf, {"avisadas": {"203.0.113.7": {"intentos": 6}}}
        )
        correo = notificador.componer_correo(
            nuevas, inf, "yo@ejemplo.es", "yo@ejemplo.es"
        )
        cuerpo = correo.get_content()
        self.assertIn("203.0.113.7", cuerpo)
        self.assertIn("6 → 12", cuerpo)
        self.assertIn("[sec-tool]", correo["Subject"])

    def test_actualizar_estado_conserva_las_demas(self):
        estado = {"avisadas": {"198.51.100.9": {"intentos": 9}}}
        inf = informe([alerta("203.0.113.7", 6)])
        nuevo = notificador.actualizar_estado(
            estado, notificador.alertas_nuevas(inf, estado), inf
        )
        self.assertEqual(nuevo["avisadas"]["198.51.100.9"]["intentos"], 9)
        self.assertEqual(nuevo["avisadas"]["203.0.113.7"]["intentos"], 6)


class TestMainSeco(unittest.TestCase):
    def test_seco_no_envia_ni_crea_estado(self):
        with tempfile.TemporaryDirectory() as tmp:
            ruta_informe = Path(tmp) / "informe.json"
            ruta_estado = Path(tmp) / "estado.json"
            ruta_informe.write_text(
                json.dumps(informe([alerta("203.0.113.7", 6)])),
                encoding="utf-8",
            )
            codigo = notificador.main(
                [str(ruta_informe), "--estado", str(ruta_estado), "--seco"]
            )
            self.assertEqual(codigo, 0)
            self.assertFalse(ruta_estado.exists())

    def test_informe_inexistente_devuelve_2(self):
        self.assertEqual(
            notificador.main(["/no/existe/informe.json", "--seco"]), 2
        )


if __name__ == "__main__":
    unittest.main()
