"""Scenario simulation harness for the Smart Perimeter Defence Mode system."""

from __future__ import annotations

from dataclasses import dataclass

from .audit import AuditLedger
from .deception import ActiveDeceptionEngine
from .fusion import SensorFusionEngine
from .models import DefenceState, SensorEvent, SensorType, ZoneConfig
from .spoofing import TopologicalSpoofDetector
from .state_machine import DefenceStateMachine


@dataclass(frozen=True)
class SimulationStep:
    """Snapshot of system posture at a simulation timestamp."""

    timestamp: float
    state: DefenceState
    peak_zone: str
    peak_score: float
    corroborated: bool
    actions_triggered: int


@dataclass(frozen=True)
class SimulationResult:
    """Summary of a completed scenario run."""

    scenario: str
    steps: tuple[SimulationStep, ...]
    final_state: DefenceState
    states_visited: tuple[DefenceState, ...]
    total_actions: int
    spoof_alerts: int
    deception_lures: int
    audit_valid: bool
    audit_entries: int
    ledger: AuditLedger


def default_perimeter_zones() -> dict[str, ZoneConfig]:
    """Create a 4-zone perimeter topology with adjacency and criticality weights."""
    return {
        "north_gate": ZoneConfig(
            zone_id="north_gate",
            name="North Vehicle Gate",
            adjacent_zones=("east_fence", "courtyard"),
            criticality=1.0,
        ),
        "east_fence": ZoneConfig(
            zone_id="east_fence",
            name="East Perimeter Fence",
            adjacent_zones=("north_gate", "server_vault"),
            criticality=1.0,
        ),
        "courtyard": ZoneConfig(
            zone_id="courtyard",
            name="Inner Courtyard",
            adjacent_zones=("north_gate", "server_vault"),
            criticality=1.05,
        ),
        "server_vault": ZoneConfig(
            zone_id="server_vault",
            name="Core Server Vault",
            adjacent_zones=("east_fence", "courtyard"),
            criticality=1.20,
        ),
    }


def _scenario_events(name: str) -> tuple[list[SensorEvent], list[float]]:
    if name == "wildlife":
        # Single-modality motion blips that decay without false lockdown
        events = [
            SensorEvent("m-east-1", "east_fence", SensorType.MOTION, 0.55, 5.0, 0.85),
            SensorEvent("m-east-1", "east_fence", SensorType.MOTION, 0.42, 9.0, 0.80),
        ]
        ticks = [0.0, 5.0, 9.0, 20.0, 40.0, 60.0]
        return events, ticks

    if name == "breach":
        # Coordinated multi-modal intrusion escalating to LOCKDOWN then recovering
        events = [
            SensorEvent("m-north-1", "north_gate", SensorType.MOTION, 0.60, 5.0, 0.90),
            SensorEvent("t-north-1", "north_gate", SensorType.THERMAL, 0.72, 8.0, 0.95),
            SensorEvent("a-court-1", "courtyard", SensorType.ACOUSTIC, 0.78, 14.0, 0.90),
            SensorEvent("m-court-1", "courtyard", SensorType.MOTION, 0.85, 16.0, 0.95),
            SensorEvent("d-vault-1", "server_vault", SensorType.ACCESS_DOOR, 0.95, 22.0, 0.98),
            SensorEvent("t-vault-1", "server_vault", SensorType.THERMAL, 0.90, 24.0, 0.95),
        ]
        ticks = [0.0, 5.0, 8.0, 14.0, 16.0, 22.0, 24.0, 60.0, 120.0, 160.0, 200.0]
        return events, ticks

    if name == "jamming":
        # RF jamming + physical tamper on east_fence
        events = [
            SensorEvent("rf-east-1", "east_fence", SensorType.RF_JAMMING, 0.88, 4.0, 0.95),
            SensorEvent("tp-east-1", "east_fence", SensorType.TAMPER, 0.96, 6.0, 1.0),
        ]
        ticks = [0.0, 4.0, 6.0, 40.0, 100.0, 140.0]
        return events, ticks

    if name == "spoof":
        # Impossible-transit diversion + credential-relay attack on server_vault
        events = [
            SensorEvent("m-north-1", "north_gate", SensorType.MOTION, 0.72, 5.0, 0.90),
            SensorEvent("m-vault-1", "server_vault", SensorType.MOTION, 0.82, 6.0, 0.92),
            SensorEvent("d-vault-1", "server_vault", SensorType.ACCESS_DOOR, 0.85, 10.0, 0.95),
        ]
        ticks = [0.0, 5.0, 6.0, 10.0, 15.0, 50.0, 110.0, 150.0]
        return events, ticks

    raise ValueError(f"Unknown scenario: {name!r}")


def run_scenario(name: str) -> SimulationResult:
    """Execute a named perimeter defence scenario end-to-end."""
    zones = default_perimeter_zones()
    fusion = SensorFusionEngine(zones)
    spoof_detector = TopologicalSpoofDetector(zones)
    deception = ActiveDeceptionEngine(zones)
    machine = DefenceStateMachine(initial_time=0.0)
    events, ticks = _scenario_events(name)

    events_sorted = sorted(events, key=lambda e: e.timestamp)
    event_idx = 0
    steps: list[SimulationStep] = []
    visited: list[DefenceState] = [machine.state]
    total_actions = 0

    def _handle_spoof_alerts(alerts: list) -> None:
        for alert in alerts:
            machine.ledger.record(
                "SPOOF_ALERT",
                {
                    "alert_type": alert.alert_type,
                    "zone_id": alert.zone_id,
                    "related_zone_id": alert.related_zone_id,
                    "reason": alert.reason,
                },
                timestamp=alert.timestamp,
            )
            fusion.ingest(
                SensorEvent(
                    sensor_id=f"spoof-guard-{alert.zone_id}",
                    zone_id=alert.zone_id,
                    sensor_type=SensorType.TAMPER,
                    value=0.90,
                    timestamp=alert.timestamp,
                    confidence=alert.confidence,
                )
            )

    for now in ticks:
        while event_idx < len(events_sorted) and events_sorted[event_idx].timestamp <= now:
            ev = events_sorted[event_idx]
            fusion.ingest(ev)
            _handle_spoof_alerts(spoof_detector.inspect(ev))
            event_idx += 1

        _handle_spoof_alerts(spoof_detector.flush_expired_checks(now))

        threats = fusion.evaluate_all(now)
        new_state, actions = machine.evaluate(threats, now)
        if new_state != visited[-1]:
            visited.append(new_state)
        total_actions += len(actions)

        for directive in deception.evaluate(new_state, threats, now):
            machine.ledger.record(
                "DECEPTION_LURE",
                {
                    "lure_zone_id": directive.lure_zone_id,
                    "protected_zone_id": directive.protected_zone_id,
                    "directive_type": directive.directive_type,
                },
                timestamp=now,
            )

        peak = max(threats.values(), key=lambda t: t.score)
        steps.append(
            SimulationStep(
                timestamp=now,
                state=new_state,
                peak_zone=peak.zone_id,
                peak_score=peak.score,
                corroborated=peak.corroborated,
                actions_triggered=len(actions),
            )
        )

    valid, _ = machine.ledger.verify()
    return SimulationResult(
        scenario=name,
        steps=tuple(steps),
        final_state=machine.state,
        states_visited=tuple(visited),
        total_actions=total_actions,
        spoof_alerts=len(spoof_detector.alerts),
        deception_lures=len(deception.directives),
        audit_valid=valid,
        audit_entries=len(machine.ledger.entries),
        ledger=machine.ledger,
    )
