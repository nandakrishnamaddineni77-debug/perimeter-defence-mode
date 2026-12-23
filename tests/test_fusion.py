"""Tests for multi-modal sensor fusion, decay, corroboration, and spatial spillover."""

import unittest

from perimeter_defence.fusion import SensorFusionEngine
from perimeter_defence.models import SensorEvent, SensorType, ZoneConfig


class TestSensorFusionEngine(unittest.TestCase):
    def setUp(self) -> None:
        self.zones = {
            "gate": ZoneConfig("gate", "Gate", adjacent_zones=("vault",), criticality=1.0),
            "vault": ZoneConfig("vault", "Vault", adjacent_zones=("gate",), criticality=1.1),
        }

    def test_temporal_decay(self) -> None:
        engine = SensorFusionEngine(self.zones, half_life_sec=10.0)
        engine.ingest(SensorEvent("m1", "gate", SensorType.MOTION, 0.8, timestamp=0.0))
        t0 = engine.evaluate_zone("gate", now=0.0).score
        t10 = engine.evaluate_zone("gate", now=10.0).score
        t30 = engine.evaluate_zone("gate", now=30.0).score

        self.assertGreater(t0, t10)
        self.assertGreater(t10, t30)
        self.assertAlmostEqual(t10 / t0, 0.5, places=1)

    def test_cross_modal_corroboration_and_spillover(self) -> None:
        engine = SensorFusionEngine(self.zones, half_life_sec=15.0, corroboration_window_sec=10.0)
        engine.ingest(SensorEvent("m1", "gate", SensorType.MOTION, 0.70, timestamp=5.0))
        single = engine.evaluate_zone("gate", now=5.0)
        self.assertFalse(single.corroborated)

        engine.ingest(SensorEvent("t1", "gate", SensorType.THERMAL, 0.75, timestamp=7.0))
        both = engine.evaluate_zone("gate", now=7.0)
        self.assertTrue(both.corroborated)
        self.assertGreater(both.score, single.score)

        # Adjacent vault should receive spatial spillover even with no local sensors
        vault_threat = engine.evaluate_zone("vault", now=7.0)
        self.assertGreater(vault_threat.score, 0.0)


if __name__ == "__main__":
    unittest.main()
