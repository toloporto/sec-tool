import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import auditor_actualizaciones


class TestActualizaciones(unittest.TestCase):
    AHORA = datetime(2026, 12, 30, tzinfo=timezone.utc)

    def test_latest_y_vieja(self):
        imgs = [{"Repository": "caddy", "Tag": "latest",
                 "CreatedAt": "2026-12-01 10:00:00 +0000 UTC"},
                {"Repository": "app", "Tag": "1.2.3",
                 "CreatedAt": "2026-01-01 10:00:00 +0000 UTC"}]
        h = auditor_actualizaciones.analizar(imgs, ahora=self.AHORA)
        self.assertEqual(len(h), 2)
        self.assertEqual(h[0]["gravedad"], "media")

    def test_fijada_y_reciente_limpia(self):
        imgs = [{"Repository": "caddy", "Tag": "2-alpine",
                 "CreatedAt": "2026-12-20 10:00:00 +0000 UTC"}]
        self.assertEqual(auditor_actualizaciones.analizar(imgs, ahora=self.AHORA), [])


if __name__ == "__main__":
    unittest.main()
