"""Topological spoofing, impossible-transit, and credential-replay detection."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass

from .models import SensorEvent, SensorType, ZoneConfig


@dataclass(frozen=True)
class SpoofAlert:
    """Alert emitted when telemetry violates physical or cross-modal consistency."""

    alert_type: str  # "IMPOSSIBLE_TRANSIT" | "CREDENTIAL_RELAY"
    zone_id: str
    related_zone_id: str | None
    confidence: float
    reason: str
    timestamp: float


def _shortest_hop_distances(zones: dict[str, ZoneConfig]) -> dict[tuple[str, str], int]:
    """Precompute all-pairs shortest hop counts across the perimeter zone graph."""
    distances: dict[tuple[str, str], int] = {}
    for start in zones:
        distances[(start, start)] = 0
        queue: deque[tuple[str, int]] = deque([(start, 0)])
        visited = {start}
        while queue:
            curr, dist = queue.popleft()
            for nxt in zones[curr].adjacent_zones:
                if nxt in zones and nxt not in visited:
                    visited.add(nxt)
                    distances[(start, nxt)] = dist + 1
                    queue.append((nxt, dist + 1))
    return distances


class TopologicalSpoofDetector:
    """Detects physically impossible zone transitions and uncorroborated door relays."""

    def __init__(
        self,
        zones: dict[str, ZoneConfig],
        min_seconds_per_hop: float = 3.0,
        physical_corroboration_window_sec: float = 4.0,
    ) -> None:
        self.zones = dict(zones)
        self.min_seconds_per_hop = min_seconds_per_hop
        self.physical_corroboration_window_sec = physical_corroboration_window_sec
        self._distances = _shortest_hop_distances(self.zones)
        self._last_high_motion: tuple[str, float] | None = None
        self._recent_physical: dict[str, float] = {}
        self._pending_door_events: list[SensorEvent] = []
        self.alerts: list[SpoofAlert] = []

    def inspect(self, event: SensorEvent) -> list[SpoofAlert]:
        """Inspect an incoming event for topological or cross-modal spoofing."""
        emitted: list[SpoofAlert] = []

        if event.sensor_type in {SensorType.MOTION, SensorType.THERMAL, SensorType.ACOUSTIC}:
            self._recent_physical[event.zone_id] = max(
                self._recent_physical.get(event.zone_id, -1e9),
                event.timestamp,
            )

        # 1. Impossible-transit / multi-vector diversion check
        if event.sensor_type == SensorType.MOTION and event.value >= 0.55:
            if self._last_high_motion is not None:
                prev_zone, prev_ts = self._last_high_motion
                if prev_zone != event.zone_id:
                    hops = self._distances.get((prev_zone, event.zone_id), 99)
                    dt = event.timestamp - prev_ts
                    min_required = hops * self.min_seconds_per_hop
                    if hops >= 2 and 0.0 <= dt < min_required:
                        alert = SpoofAlert(
                            alert_type="IMPOSSIBLE_TRANSIT",
                            zone_id=event.zone_id,
                            related_zone_id=prev_zone,
                            confidence=0.92,
                            reason=(
                                f"Motion jumped {hops} hops ({prev_zone} -> {event.zone_id}) "
                                f"in {dt:.1f}s (< {min_required:.1f}s physical minimum)"
                            ),
                            timestamp=event.timestamp,
                        )
                        self.alerts.append(alert)
                        emitted.append(alert)
            self._last_high_motion = (event.zone_id, event.timestamp)

        # 2. Credential-relay / ghost-badge check: ACCESS_DOOR without physical presence
        if event.sensor_type == SensorType.ACCESS_DOOR and event.value >= 0.60:
            self._pending_door_events.append(event)

        emitted.extend(self.flush_expired_checks(event.timestamp))
        return emitted

    def flush_expired_checks(self, now: float) -> list[SpoofAlert]:
        """Evaluate pending door events whose physical corroboration window has elapsed."""
        emitted: list[SpoofAlert] = []
        still_pending: list[SensorEvent] = []

        for door_ev in self._pending_door_events:
            last_phys = self._recent_physical.get(door_ev.zone_id, -1e9)
            if abs(door_ev.timestamp - last_phys) <= self.physical_corroboration_window_sec:
                # Corroborated by physical presence
                continue
            if now - door_ev.timestamp >= self.physical_corroboration_window_sec:
                alert = SpoofAlert(
                    alert_type="CREDENTIAL_RELAY",
                    zone_id=door_ev.zone_id,
                    related_zone_id=None,
                    confidence=0.88,
                    reason=(
                        f"Access door trigger in {door_ev.zone_id} without matching "
                        f"motion/thermal presence within {self.physical_corroboration_window_sec:.1f}s"
                    ),
                    timestamp=now,
                )
                self.alerts.append(alert)
                emitted.append(alert)
            else:
                still_pending.append(door_ev)

        self._pending_door_events = still_pending
        return emitted
