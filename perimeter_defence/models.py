"""Core data models for the Smart Perimeter Defence Mode system."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class SensorType(str, Enum):
    """Supported physical and cyber perimeter sensor modalities."""

    MOTION = "motion"
    THERMAL = "thermal"
    ACOUSTIC = "acoustic"
    RF_JAMMING = "rf_jamming"
    ACCESS_DOOR = "access_door"
    TAMPER = "tamper"


class DefenceState(str, Enum):
    """Ordered escalation states for the Defence Mode state machine."""

    STANDBY = "STANDBY"
    VIGILANT = "VIGILANT"
    ELEVATED = "ELEVATED"
    LOCKDOWN = "LOCKDOWN"
    RECOVERY = "RECOVERY"


@dataclass(frozen=True)
class ZoneConfig:
    """Topology and criticality metadata for a monitored perimeter zone."""

    zone_id: str
    name: str
    adjacent_zones: tuple[str, ...] = ()
    criticality: float = 1.0


@dataclass(frozen=True)
class SensorEvent:
    """Normalized telemetry event emitted by a perimeter sensor."""

    sensor_id: str
    zone_id: str
    sensor_type: SensorType
    value: float
    timestamp: float
    confidence: float = 1.0
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not 0.0 <= self.value <= 1.0:
            raise ValueError(f"SensorEvent.value must be in [0.0, 1.0], got {self.value}")
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError(
                f"SensorEvent.confidence must be in [0.0, 1.0], got {self.confidence}"
            )


@dataclass(frozen=True)
class ZoneThreat:
    """Computed threat posture for a specific zone at a point in time."""

    zone_id: str
    score: float
    active_modalities: frozenset[SensorType]
    corroborated: bool
    last_updated: float


@dataclass(frozen=True)
class CountermeasureAction:
    """Record of an automated or operator-triggered defensive countermeasure."""

    action_id: str
    zone_id: str
    target_state: DefenceState
    action_type: str
    description: str
    timestamp: float
    executed: bool = True


@dataclass(frozen=True)
class AuditEntry:
    """Tamper-evident hash-chained audit record."""

    index: int
    timestamp: float
    event_type: str
    payload: dict[str, Any]
    prev_hash: str
    entry_hash: str
