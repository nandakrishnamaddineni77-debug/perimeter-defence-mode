"""Tests for topological spoof detection, active deception, and spoof scenario."""

import unittest

from perimeter_defence.deception import ActiveDeceptionEngine
from perimeter_defence.models import DefenceState, SensorEvent, SensorType, ZoneThreat
from perimeter_defence.simulator import default_perimeter_zones, run_scenario
from perimeter_defence.spoofing import TopologicalSpoofDetector


class TestSpoofingAndDeception(unittest.TestCase):
    def test_impossible_transit_detection(self) -> None:
        zones = default_perimeter_zones()
        detector = TopologicalSpoofDetector(zones, min_seconds_per_hop=3.0)

        # north_gate -> server_vault is 2 hops (min 6.0s); 1.0s jump is physically impossible
        self.assertEqual(
            detector.inspect(SensorEvent("m1", "north_gate", SensorType.MOTION, 0.75, 5.0)),
            [],
        )
        alerts = detector.inspect(
            SensorEvent("m2", "server_vault", SensorType.MOTION, 0.80, 6.0)
        )
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].alert_type, "IMPOSSIBLE_TRANSIT")

    def test_credential_relay_detection(self) -> None:
        zones = default_perimeter_zones()
        detector = TopologicalSpoofDetector(zones, physical_corroboration_window_sec=4.0)

        detector.inspect(
            SensorEvent("d1", "server_vault", SensorType.ACCESS_DOOR, 0.85, 10.0)
        )
        # No motion/thermal presence within 4s -> triggers CREDENTIAL_RELAY
        alerts = detector.flush_expired_checks(14.5)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].alert_type, "CREDENTIAL_RELAY")

    def test_active_deception_lure_targets_non_critical_adjacent_zone(self) -> None:
        zones = default_perimeter_zones()
        engine = ActiveDeceptionEngine(zones)
        threats = {
            "north_gate": ZoneThreat(
                zone_id="north_gate",
                score=0.80,
                active_modalities=frozenset({SensorType.MOTION, SensorType.THERMAL}),
                corroborated=True,
                last_updated=10.0,
            )
        }
        directives = engine.evaluate(DefenceState.LOCKDOWN, threats, now=10.0)
        self.assertEqual(len(directives), 1)
        self.assertEqual(directives[0].protected_zone_id, "courtyard")
        self.assertEqual(directives[0].lure_zone_id, "east_fence")

    def test_spoof_scenario_end_to_end(self) -> None:
        res = run_scenario("spoof")
        self.assertGreaterEqual(res.spoof_alerts, 1)
        self.assertGreaterEqual(res.deception_lures, 1)
        self.assertIn(DefenceState.LOCKDOWN, res.states_visited)
        self.assertTrue(res.audit_valid)


if __name__ == "__main__":
    unittest.main()
