"""Zone-aware countermeasure orchestrator with pluggable actuator hooks."""

from __future__ import annotations

import itertools
from collections.abc import Callable

from .models import CountermeasureAction, DefenceState

ActionHandler = Callable[[CountermeasureAction], None]

_STATE_POLICIES: dict[DefenceState, tuple[tuple[str, str], ...]] = {
    DefenceState.STANDBY: (
        ("NORMAL_POLLING", "Restore nominal sensor polling and release temporary holds"),
    ),
    DefenceState.VIGILANT: (
        ("BOOST_TELEMETRY", "Increase sensor sampling rate and enable high-res buffering"),
        ("OPERATOR_ALERT", "Dispatch low-priority situational awareness notice"),
    ),
    DefenceState.ELEVATED: (
        ("ACTIVATE_FLOODLIGHTS", "Illuminate affected and adjacent perimeter zones"),
        ("CHALLENGE_ACCESS", "Require multi-factor verification at zone access points"),
    ),
    DefenceState.LOCKDOWN: (
        ("MAGLOCK_SEAL", "Engage magnetic/bolted locks across affected perimeter zones"),
        ("FORENSIC_SNAPSHOT", "Freeze ring-buffer telemetry and capture forensic state"),
        ("ISOLATE_EXTERNAL_IO", "Sever non-emergency external network and relay bridges"),
    ),
    DefenceState.RECOVERY: (
        ("PHASED_DIAGNOSTIC", "Verify sensor heartbeats and physical seal integrity"),
    ),
}


class CountermeasureOrchestrator:
    """Dispatches graduated defensive actions per Defence Mode state and hot zones."""

    def __init__(self) -> None:
        self._counter = itertools.count(1)
        self._handlers: dict[str, list[ActionHandler]] = {}
        self.history: list[CountermeasureAction] = []

    def register_handler(self, action_type: str, handler: ActionHandler) -> None:
        """Attach a callback invoked whenever `action_type` is dispatched."""
        self._handlers.setdefault(action_type, []).append(handler)

    def execute_for_state(
        self,
        state: DefenceState,
        hot_zones: list[str],
        timestamp: float,
    ) -> list[CountermeasureAction]:
        """Generate and execute all policy actions for the entered state."""
        targets = hot_zones if hot_zones else ["PERIMETER"]
        dispatched: list[CountermeasureAction] = []

        for action_type, desc in _STATE_POLICIES.get(state, ()):
            for zone_id in targets:
                action = CountermeasureAction(
                    action_id=f"CM-{next(self._counter):05d}",
                    zone_id=zone_id,
                    target_state=state,
                    action_type=action_type,
                    description=desc,
                    timestamp=timestamp,
                    executed=True,
                )
                for handler in self._handlers.get(action_type, ()):
                    handler(action)
                self.history.append(action)
                dispatched.append(action)

        return dispatched
