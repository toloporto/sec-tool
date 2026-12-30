import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import exportador_siem as exp

INFORME = {
    "timestamp": "2026-12-30T09:00:00+01:00",
    "umbral": 5,
    "alerts": [
        {"ip": "203.0.113.7", "intentos": 12,
         "usuarios": {"admin": 8, "root": 4},
         "primera_vez": "Dec 30 08:01:00", "ultima_vez": "Dec 30 08:59:00"},
        {"ip": "198.51.100.3", "intentos": 6,
         "usuarios": {"antolin": 6},
         "primera_vez": "Dec 30 08:10:00", "ultima_vez": "Dec 30 08:40:00"},
    ],
}


class TestEventos(unittest.TestCase):
    def test_evento_ecs(self):
        eventos = exp.construir_eventos(INFORME, host="portatil")
        self.assertEqual(len(eventos), 2)
        e = eventos[0]
        self.assertEqual(e["source"]["ip"], "203.0.113.7")
        self.assertEqual(e["sec_tool"]["intentos"], 12)
        self.assertEqual(e["host"]["name"], "portatil")
        self.assertIn("203.0.113.7", e["message"])

    def test_sin_alertas(self):
        self.assertEqual(exp.construir_eventos({"alerts": []}), [])

    def test_filtro_nuevos_y_escalada(self):
        eventos = exp.construir_eventos(INFORME)
        # 203... ya exportada con 12 (no se duplicó); 198... es nueva.
        nuevos = exp.filtrar_nuevos(eventos, {"203.0.113.7": 12})
        self.assertEqual([e["source"]["ip"] for e in nuevos], ["198.51.100.3"])
        # Con 6 anteriores, 12 es el doble: vuelve a exportarse.
        nuevos = exp.filtrar_nuevos(eventos, {"203.0.113.7": 6, "198.51.100.3": 6})
        self.assertEqual([e["source"]["ip"] for e in nuevos], ["203.0.113.7"])


class TestSalidas(unittest.TestCase):
    def test_ndjson_una_linea_por_evento(self):
        texto = exp.lineas_ndjson(exp.construir_eventos(INFORME))
        lineas = texto.strip().split("\n")
        self.assertEqual(len(lineas), 2)
        self.assertEqual(json.loads(lineas[0])["source"]["ip"], "203.0.113.7")

    def test_syslog_udp(self):
        with mock.patch("exportador_siem.socket.socket") as clase:
            sock = clase.return_value.__enter__.return_value
            exp.enviar_syslog(exp.construir_eventos(INFORME), "192.168.1.10:514")
        self.assertEqual(sock.sendto.call_count, 2)
        destino = sock.sendto.call_args_list[0].args[1]
        self.assertEqual(destino, ("192.168.1.10", 514))

    def test_syslog_destino_invalido(self):
        with self.assertRaises(ValueError):
            exp.enviar_syslog([], "sin-puerto")

    def test_payload_bulk(self):
        payload = exp.payload_bulk(exp.construir_eventos(INFORME), "sec-tool-ssh")
        lineas = payload.decode().strip().split("\n")
        self.assertEqual(len(lineas), 4)  # acción + documento, por evento
        self.assertEqual(json.loads(lineas[0])["index"]["_index"], "sec-tool-ssh")

    def test_elasticsearch_con_api_key(self):
        respuesta = io.BytesIO(json.dumps({"errors": False}).encode())
        respuesta.__enter__ = lambda s: s
        respuesta.__exit__ = lambda s, *a: False
        with mock.patch.dict(os.environ, {"SEC_TOOL_ES_API_KEY": "secreto"}), \
             mock.patch("exportador_siem.urllib.request.urlopen",
                        return_value=respuesta) as abrir:
            exp.enviar_elasticsearch(exp.construir_eventos(INFORME),
                                     "https://localhost:9200", "sec-tool-ssh")
        peticion = abrir.call_args.args[0]
        self.assertEqual(peticion.full_url, "https://localhost:9200/_bulk")
        self.assertEqual(peticion.headers["Authorization"], "ApiKey secreto")


class TestMain(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.informe = Path(self.tmp.name) / "informe.json"
        self.informe.write_text(json.dumps(INFORME), encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def test_seco_no_crea_estado(self):
        estado = Path(self.tmp.name) / "estado.json"
        codigo = exp.main([str(self.informe), "--seco", "--estado", str(estado)])
        self.assertEqual(codigo, 0)
        self.assertFalse(estado.exists())

    def test_ndjson_con_estado_no_repite(self):
        salida = Path(self.tmp.name) / "eventos.ndjson"
        estado = Path(self.tmp.name) / "estado.json"
        args = [str(self.informe), "--salida", str(salida),
                "--estado", str(estado)]
        self.assertEqual(exp.main(args), 0)
        self.assertEqual(exp.main(args), 0)  # segunda vez: nada nuevo
        self.assertEqual(len(salida.read_text().strip().split("\n")), 2)
        self.assertEqual(json.loads(estado.read_text())["203.0.113.7"], 12)

    def test_informe_invalido(self):
        malo = Path(self.tmp.name) / "malo.json"
        malo.write_text("no es json", encoding="utf-8")
        self.assertEqual(exp.main([str(malo)]), 2)


if __name__ == "__main__":
    unittest.main()
