"""Tests for the SHA-256 hash-chained AuditLedger."""

import unittest

from perimeter_defence.audit import AuditLedger
from perimeter_defence.models import AuditEntry


class TestAuditLedger(unittest.TestCase):
    def test_chain_integrity_and_tamper_detection(self) -> None:
        ledger = AuditLedger()
        ledger.record("SYSTEM_INIT", {"state": "STANDBY"}, timestamp=1.0)
        ledger.record("STATE_TRANSITION", {"from": "STANDBY", "to": "VIGILANT"}, timestamp=5.0)
        ledger.record("COUNTERMEASURE", {"action_id": "CM-00001"}, timestamp=5.0)

        valid, reason = ledger.verify()
        self.assertTrue(valid)
        self.assertIsNone(reason)

        # Simulate tampering with entry index 1 payload
        tampered = AuditEntry(
            index=ledger.entries[1].index,
            timestamp=ledger.entries[1].timestamp,
            event_type=ledger.entries[1].event_type,
            payload={"from": "STANDBY", "to": "LOCKDOWN"},
            prev_hash=ledger.entries[1].prev_hash,
            entry_hash=ledger.entries[1].entry_hash,
        )
        ledger._entries[1] = tampered  # noqa: SLF001

        valid_after, reason_after = ledger.verify()
        self.assertFalse(valid_after)
        self.assertIn("tampered", reason_after or "")


if __name__ == "__main__":
    unittest.main()
