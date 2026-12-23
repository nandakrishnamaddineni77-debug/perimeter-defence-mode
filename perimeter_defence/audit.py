"""Tamper-evident SHA-256 hash-chained audit ledger."""

from __future__ import annotations

import hashlib
import json
import time
from typing import Any

from .models import AuditEntry

GENESIS_HASH = "0" * 64


def _compute_hash(
    index: int,
    timestamp: float,
    event_type: str,
    payload: dict[str, Any],
    prev_hash: str,
) -> str:
    canonical = json.dumps(
        {
            "index": index,
            "timestamp": round(timestamp, 6),
            "event_type": event_type,
            "payload": payload,
            "prev_hash": prev_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class AuditLedger:
    """Append-only cryptographic audit log for state transitions and countermeasures."""

    def __init__(self) -> None:
        self._entries: list[AuditEntry] = []

    @property
    def entries(self) -> tuple[AuditEntry, ...]:
        """Return an immutable snapshot of all recorded entries."""
        return tuple(self._entries)

    def record(
        self,
        event_type: str,
        payload: dict[str, Any],
        timestamp: float | None = None,
    ) -> AuditEntry:
        """Append a new hash-chained entry to the ledger."""
        ts = time.time() if timestamp is None else timestamp
        index = len(self._entries)
        prev_hash = self._entries[-1].entry_hash if self._entries else GENESIS_HASH
        entry_hash = _compute_hash(index, ts, event_type, payload, prev_hash)
        entry = AuditEntry(
            index=index,
            timestamp=ts,
            event_type=event_type,
            payload=dict(payload),
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )
        self._entries.append(entry)
        return entry

    def verify(self) -> tuple[bool, str | None]:
        """Verify integrity of the entire hash chain.

        Returns:
            (True, None) if valid, or (False, reason) on first mismatch.
        """
        expected_prev = GENESIS_HASH
        for expected_idx, entry in enumerate(self._entries):
            if entry.index != expected_idx:
                return False, f"Index mismatch at {expected_idx}: got {entry.index}"
            if entry.prev_hash != expected_prev:
                return False, f"Chain broken at index {expected_idx}: prev_hash mismatch"
            recomputed = _compute_hash(
                entry.index,
                entry.timestamp,
                entry.event_type,
                entry.payload,
                entry.prev_hash,
            )
            if entry.entry_hash != recomputed:
                return False, f"Hash mismatch at index {expected_idx}: payload tampered"
            expected_prev = entry.entry_hash
        return True, None

    def export_json(self) -> str:
        """Serialize the audit ledger to formatted JSON."""
        data = [
            {
                "index": e.index,
                "timestamp": e.timestamp,
                "event_type": e.event_type,
                "payload": e.payload,
                "prev_hash": e.prev_hash,
                "entry_hash": e.entry_hash,
            }
            for e in self._entries
        ]
        return json.dumps(data, indent=2, sort_keys=True)
