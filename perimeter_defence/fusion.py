"""Multi-modal sensor fusion engine with gated EWMA baseline, decay, and spatial correlation."""

from __future__ import annotations

import math
from dataclasses import dataclass

from .models import SensorEvent, SensorType, ZoneConfig, ZoneThreat

MODALITY_WEIGHTS: dict[SensorType, float] = {
    SensorType.TAMPER: 1.00,
    SensorType.RF_JAMMING: 0.92,
    SensorType.ACCESS_DOOR: 0.85,
    SensorType.THERMAL: 0.78,
    SensorType.MOTION: 0.68,
    SensorType.ACOUSTIC: 0.60,
}

HIGH_PRIORITY_MODALITIES: frozenset[SensorType] = frozenset(
    {SensorType.TAMPER, SensorType.RF_JAMMING}
)


@dataclass
class _SensorBaseline:
    """Gated EWMA tracker that resists baseline poisoning during active attacks."""

    mean: float = 0.05
    variance: float = 0.005
    initialized: bool = False

    def anomaly_factor(self, value: float) -> float:
        """Compute bounded [0, 1] anomaly score relative to recent quiet baseline."""
        if not self.initialized:
            return value
        std = max(math.sqrt(self.variance), 0.05)
        z = max(0.0, (value - self.mean) / std)
        # Smooth saturation: z=1 -> ~0.0, z=3 -> ~0.63, z=5 -> ~0.86
        z_component = 1.0 - math.exp(-0.5 * max(0.0, z - 1.0))
        return max(value, 0.5 * value + 0.5 * z_component)

    def update(self, value: float, alpha: float = 0.15) -> None:
        """Update baseline only for non-extreme readings to prevent slow-burn poisoning."""
        if not self.initialized:
            self.mean = min(value, 0.35)
            self.variance = 0.005
            self.initialized = True
            return
        if value > 0.65:
            return
        diff = value - self.mean
        self.mean += alpha * diff
        self.variance = (1.0 - alpha) * (self.variance + alpha * diff * diff)


@dataclass(frozen=True)
class _BufferedSignal:
    sensor_type: SensorType
    strength: float
    timestamp: float


class SensorFusionEngine:
    """Fuses heterogeneous perimeter sensor streams into per-zone threat scores."""

    def __init__(
        self,
        zones: dict[str, ZoneConfig],
        half_life_sec: float = 15.0,
        corroboration_window_sec: float = 10.0,
        spatial_spillover: float = 0.25,
    ) -> None:
        if half_life_sec <= 0:
            raise ValueError("half_life_sec must be positive")
        self.zones = dict(zones)
        self.half_life_sec = half_life_sec
        self.corroboration_window_sec = corroboration_window_sec
        self.spatial_spillover = spatial_spillover
        self._baselines: dict[str, _SensorBaseline] = {}
        self._signals: dict[str, list[_BufferedSignal]] = {
            zid: [] for zid in self.zones
        }

    def ingest(self, event: SensorEvent) -> None:
        """Ingest a sensor event, score its anomaly, and buffer it for fusion."""
        if event.zone_id not in self.zones:
            raise KeyError(f"Unknown zone_id: {event.zone_id!r}")

        baseline = self._baselines.setdefault(event.sensor_id, _SensorBaseline())
        anomaly = baseline.anomaly_factor(event.value)
        baseline.update(event.value)

        weight = MODALITY_WEIGHTS.get(event.sensor_type, 0.6)
        strength = min(1.0, anomaly * event.confidence * weight)

        buf = self._signals[event.zone_id]
        buf.append(
            _BufferedSignal(
                sensor_type=event.sensor_type,
                strength=strength,
                timestamp=event.timestamp,
            )
        )
        self._prune_zone(event.zone_id, event.timestamp)

    def _prune_zone(self, zone_id: str, now: float) -> None:
        max_age = self.half_life_sec * 6.0
        self._signals[zone_id] = [
            s for s in self._signals[zone_id] if 0.0 <= (now - s.timestamp) <= max_age
        ]

    def _decayed_modality_peaks(
        self, zone_id: str, now: float
    ) -> tuple[dict[SensorType, float], set[SensorType]]:
        """Return peak decayed strength per modality and recent modalities in window."""
        peaks: dict[SensorType, float] = {}
        recent_modalities: set[SensorType] = set()
        for sig in self._signals.get(zone_id, ()):
            age = now - sig.timestamp
            if age < 0:
                continue
            decay = 0.5 ** (age / self.half_life_sec)
            decayed = sig.strength * decay
            if decayed > peaks.get(sig.sensor_type, 0.0):
                peaks[sig.sensor_type] = decayed
            if age <= self.corroboration_window_sec and decayed >= 0.22:
                recent_modalities.add(sig.sensor_type)
        return peaks, recent_modalities

    def _raw_zone_score(self, zone_id: str, now: float) -> tuple[float, frozenset[SensorType], bool]:
        peaks, recent_modalities = self._decayed_modality_peaks(zone_id, now)
        if not peaks:
            return 0.0, frozenset(), False

        # Combine independent modalities probabilistically: 1 - prod(1 - p_i)
        # Prevents a single noisy sensor from saturating via repeated pings.
        complement = 1.0
        for val in peaks.values():
            complement *= 1.0 - min(0.99, val)
        combined = 1.0 - complement

        corroborated = len(recent_modalities) >= 2
        if corroborated:
            combined = min(1.0, combined * 1.30)

        active = frozenset(m for m, v in peaks.items() if v >= 0.15)
        return combined, active, corroborated

    def evaluate_zone(self, zone_id: str, now: float) -> ZoneThreat:
        """Compute fused threat posture for a single zone including spatial spillover."""
        if zone_id not in self.zones:
            raise KeyError(f"Unknown zone_id: {zone_id!r}")

        self._prune_zone(zone_id, now)
        base_score, active, corroborated = self._raw_zone_score(zone_id, now)

        zone_cfg = self.zones[zone_id]
        neighbor_boost = 0.0
        for adj_id in zone_cfg.adjacent_zones:
            if adj_id in self.zones:
                adj_score, _, _ = self._raw_zone_score(adj_id, now)
                neighbor_boost = max(neighbor_boost, adj_score * self.spatial_spillover)

        total = min(1.0, (base_score + neighbor_boost) * zone_cfg.criticality)
        return ZoneThreat(
            zone_id=zone_id,
            score=round(total, 4),
            active_modalities=active,
            corroborated=corroborated,
            last_updated=now,
        )

    def evaluate_all(self, now: float) -> dict[str, ZoneThreat]:
        """Evaluate threat posture across all configured perimeter zones."""
        return {zid: self.evaluate_zone(zid, now) for zid in self.zones}
