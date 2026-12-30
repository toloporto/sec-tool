import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import bloqueador

AHORA = datetime(2026, 12, 30, tzinfo=timezone.utc)


class TestBloqueador(unittest.TestCase):
    def test_bloquea_ip_publica_media_o_superior(self):
        detecciones = [{"ip": "203.0.113.7", "severidad": "media",
                        "mitre": "T1110.001"}]
        # 203.0.113.0/24 es rango de documentación: is_private lo marca.
        # Se usa una IP pública real de ejemplo para el plan.
        detecciones[0]["ip"] = "45.155.204.10"
        plan = bloqueador.planificar(detecciones, set(), 24, AHORA)
        self.assertEqual(len(plan), 1)
        self.assertEqual(plan[0]["comando"][:4],
                         ["ufw", "deny", "from", "45.155.204.10"])

    def test_nunca_bloquea_privadas_ni_loopback(self):
        for ip in ("192.168.1.24", "127.0.0.1", "10.0.0.5", "172.18.0.4"):
            self.assertFalse(bloqueador.es_bloqueable(ip, set()), ip)

    def test_lista_blanca_y_severidad_baja_no_bloquean(self):
        detecciones = [
            {"ip": "45.155.204.10", "severidad": "alta"},
            {"ip": "45.155.204.11", "severidad": "baja"},
        ]
        plan = bloqueador.planificar(detecciones, {"45.155.204.10"}, 24, AHORA)
        self.assertEqual(plan, [])

    def test_caducidad_y_limpieza(self):
        plan = bloqueador.planificar(
            [{"ip": "45.155.204.10", "severidad": "alta"}], set(), 24, AHORA)
        estado = [{"ip": plan[0]["ip"], "caduca": plan[0]["caduca"]}]
        self.assertEqual(bloqueador.caducados(estado, AHORA), [])
        despues = AHORA + timedelta(hours=25)
        limpieza = bloqueador.caducados(estado, despues)
        self.assertEqual(len(limpieza), 1)
        self.assertEqual(limpieza[0]["comando"][:3], ["ufw", "delete", "deny"])
