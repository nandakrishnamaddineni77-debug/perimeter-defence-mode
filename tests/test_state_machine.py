"""Tests for the hysteresis Defence Mode state machine."""

import unittest

from perimeter_defence.models import DefenceState, SensorType, ZoneThreat
from perimeter_defence.state_machine import DefenceStateMachine, StateThresholds


class TestDefenceStateMachine(unittest.TestCase):
    def _threat(
        self,
        score: float,
        corroborated: bool = False,
        modalities: frozenset[SensorType] = frozenset({SensorType.MOTION}),
    ) -> dict[str, ZoneThreat]:
        return {
            "north_gate": ZoneThreat(
                zone_id="north_gate",
                score=score,
                active_modalities=modalities,
                corroborated=corroborated,
                last_updated=0.0,
            )
        }

    def test_escalation_and_dwell_hysteresis(self) -> None:
        thresholds = StateThresholds(
            vigilant_min_dwell_sec=10.0,
            elevated_min_dwell_sec=20.0,
            lockdown_min_dwell_sec=30.0,
            recovery_hold_sec=15.0,
        )
        sm = DefenceStateMachine(thresholds=thresholds, initial_time=0.0)
        self.assertEqual(sm.state, DefenceState.STANDBY)

        # Enter VIGILANT
        state, actions = sm.evaluate(self._threat(0.32), now=5.0)
        self.assertEqual(state, DefenceState.VIGILANT)
        self.assertTrue(len(actions) > 0)

        # Score drops immediately, but dwell time prevents premature de-escalation
        state, _ = sm.evaluate(self._threat(0.05), now=8.0)
        self.assertEqual(state, DefenceState.VIGILANT)

        # Once dwell time passes, drops back to STANDBY
        state, _ = sm.evaluate(self._threat(0.05), now=16.0)
        self.assertEqual(state, DefenceState.STANDBY)

    def test_lockdown_recovery_and_manual_override(self) -> None:
        thresholds = StateThresholds(
            lockdown_min_dwell_sec=20.0,
            recovery_hold_sec=10.0,
        )
        sm = DefenceStateMachine(thresholds=thresholds, initial_time=0.0)

        state, _ = sm.evaluate(
            self._threat(0.85, corroborated=True, modalities=frozenset({SensorType.MOTION, SensorType.THERMAL})),
            now=2.0,
        )
        self.assertEqual(state, DefenceState.LOCKDOWN)

        # De-escalates to RECOVERY after lockdown dwell + quiet
        state, _ = sm.evaluate(self._threat(0.10), now=25.0)
        self.assertEqual(state, DefenceState.RECOVERY)

        # De-escalates to STANDBY after recovery hold
        state, _ = sm.evaluate(self._threat(0.05), now=36.0)
        self.assertEqual(state, DefenceState.STANDBY)

        # Manual override with lock
        sm.manual_override(DefenceState.ELEVATED, "op-42", "vip_visit", now=40.0, lock=True)
        self.assertEqual(sm.state, DefenceState.ELEVATED)
        state, _ = sm.evaluate(self._threat(0.0), now=100.0)
        self.assertEqual(state, DefenceState.ELEVATED)

        valid, _ = sm.ledger.verify()
        self.assertTrue(valid)


if __name__ == "__main__":
    unittest.main()
