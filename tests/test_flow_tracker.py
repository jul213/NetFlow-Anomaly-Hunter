#!/usr/bin/env python3
import os
import sys
import types
import unittest

# Simular 'bcc' para importar src/netflow_hunter.py sin BCC ni privilegios de kernel
if "bcc" not in sys.modules:
    fake_bcc = types.ModuleType("bcc")
    fake_bcc.BPF = object
    sys.modules["bcc"] = fake_bcc

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))
import netflow_hunter  # noqa: E402


class TestFlowTracker(unittest.TestCase):
    def setUp(self):
        self.tracker = netflow_hunter.FlowTracker(
            window_sec=10.0,
            burst_limit=4,
            spread_limit=3,
        )

    def test_flujo_normal_en_puerto_base(self):
        sev, motivos, metricas = self.tracker.evaluar(
            ahora=100.0,
            pid=1234,
            uid=1000,
            proceso="curl",
            ip_dst="93.184.216.34",
            puerto_dst=443,
        )
        self.assertEqual(sev, "INFO")
        self.assertIn("flujo_base_normal", motivos)
        self.assertEqual(metricas["total_flujo"], 1)

    def test_puerto_alto_riesgo_es_critico(self):
        sev, motivos, _ = self.tracker.evaluar(
            ahora=100.0,
            pid=2222,
            uid=1000,
            proceso="python3",
            ip_dst="1.1.1.1",
            puerto_dst=4444,
        )
        self.assertEqual(sev, "CRITICO")
        self.assertIn("puerto_alto_riesgo:4444", motivos)

    def test_rafaga_dentro_de_ventana_y_caducidad(self):
        # 4 conexiones al mismo destino en 3 segundos -> supera burst_limit=4
        for offset in (0.0, 1.0, 2.0, 3.0):
            sev, motivos, metricas = self.tracker.evaluar(
                ahora=200.0 + offset,
                pid=3333,
                uid=1000,
                proceso="worker",
                ip_dst="10.0.0.5",
                puerto_dst=443,
            )

        self.assertEqual(sev, "CRITICO")
        self.assertTrue(any(m.startswith("rafaga_flujo:4/") for m in motivos))
        self.assertEqual(metricas["rafaga_ventana"], 4)

        # Tras avanzar hasta 215.0 (12.0s desde 203.0 > window_sec=10.0), la ráfaga previa caduca
        sev_despues, _, metricas_despues = self.tracker.evaluar(
            ahora=215.0,
            pid=3333,
            uid=1000,
            proceso="worker",
            ip_dst="10.0.0.5",
            puerto_dst=443,
        )
        self.assertEqual(sev_despues, "INFO")
        self.assertEqual(metricas_despues["rafaga_ventana"], 1)
        self.assertEqual(metricas_despues["total_flujo"], 5)

    def test_dispersion_de_puertos_por_proceso(self):
        # Un mismo proceso conecta a 3 puertos distintos en la ventana -> spread_limit=3
        puertos = [80, 443, 8080]
        ultimo_sev = "INFO"
        ultimos_motivos = []

        for idx, pt in enumerate(puertos):
            ultimo_sev, ultimos_motivos, _ = self.tracker.evaluar(
                ahora=300.0 + idx,
                pid=4444,
                uid=1000,
                proceso="scanner_sim",
                ip_dst="192.168.1.10",
                puerto_dst=pt,
            )

        self.assertEqual(ultimo_sev, "ALERTA")
        self.assertTrue(any(m.startswith("dispersion_puertos:3/") for m in ultimos_motivos))


if __name__ == "__main__":
    unittest.main()