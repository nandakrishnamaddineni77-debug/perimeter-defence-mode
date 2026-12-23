"""End-to-end scenario tests for the Perimeter Defence Mode simulator."""

import unittest

from perimeter_defence.models import DefenceState
from perimeter_defence.simulator import run_scenario


class TestSimulator(unittest.TestCase):
    def test_wildlife_avoids_lockdown(self) -> None:
        res = run_scenario("wildlife")
        self.assertNotIn(DefenceState.LOCKDOWN, res.states_visited)
        self.assertEqual(res.final_state, DefenceState.STANDBY)
        self.assertTrue(res.audit_valid)

    def test_breach_escalates_to_lockdown_and_recovers(self) -> None:
        res = run_scenario("breach")
        self.assertIn(DefenceState.LOCKDOWN, res.states_visited)
        self.assertIn(DefenceState.RECOVERY, res.states_visited)
        self.assertEqual(res.final_state, DefenceState.STANDBY)
        self.assertTrue(res.audit_valid)

    def test_jamming_triggers_lockdown(self) -> None:
        res = run_scenario("jamming")
        self.assertIn(DefenceState.LOCKDOWN, res.states_visited)
        self.assertTrue(res.audit_valid)


if __name__ == "__main__":
    unittest.main()
