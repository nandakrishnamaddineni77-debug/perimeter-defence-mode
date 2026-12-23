"""Hysteresis-driven Defence Mode state machine with dwell-time guards and audit logging."""

from __future__ import annotations

from dataclasses import dataclass

from .audit import AuditLedger
from .countermeasures import CountermeasureOrchestrator
from .fusion import HIGH_PRIORITY_MODALITIES
from .models import CountermeasureAction, DefenceState, ZoneThreat


@dataclass(frozen=True)
class StateThresholds:
    """Asymmetric escalation and de-escalation thresholds with dwell times."""

    vigilant_enter: float = 0.28
    vigilant_exit: float = 0.15
    elevated_enter: float = 0.55
    elevated_corroborated_enter: float = 0.45
    elevated_exit: float = 0.35
    lockdown_enter: float = 0.78
    lockdown_exit: float = 0.30
    recovery_exit: float = 0.18

    vigilant_min_dwell_sec: float = 15.0
    elevated_min_dwell_sec: float = 30.0
    lockdown_min_dwell_sec: float = 60.0
    recovery_hold_sec: float = 30.0


class DefenceStateMachine:
    """Coordinates Defence Mode transitions from fused zone threats."""

    def __init__(
        self,
        ledger: AuditLedger | None = None,
        orchestrator: CountermeasureOrchestrator | None = None,
        thresholds: StateThresholds | None = None,
        initial_time: float = 0.0,
    ) -> None:
        self.ledger = ledger or AuditLedger()
        self.orchestrator = orchestrator or CountermeasureOrchestrator()
        self.thresholds = thresholds or StateThresholds()
        self._state: DefenceState = DefenceState.STANDBY
        self._state_entered_at: float = initial_time
        self._manual_lock: bool = False

        self.ledger.record(
            "SYSTEM_INIT",
            {"state": self._state.value},
            timestamp=initial_time,
        )

    @property
    def state(self) -> DefenceState:
        return self._state

    @property
    def state_entered_at(self) -> float:
        return self._state_entered_at

    def _transition(
        self,
        new_state: DefenceState,
        now: float,
        reason: str,
        hot_zones: list[str],
    ) -> list[CountermeasureAction]:
        prev_state = self._state
        self._state = new_state
        self._state_entered_at = now
        self.ledger.record(
            "STATE_TRANSITION",
            {
                "from": prev_state.value,
                "to": new_state.value,
                "reason": reason,
                "hot_zones": hot_zones,
            },
            timestamp=now,
        )
        actions = self.orchestrator.execute_for_state(new_state, hot_zones, now)
        for act in actions:
            self.ledger.record(
                "COUNTERMEASURE",
                {
                    "action_id": act.action_id,
                    "zone_id": act.zone_id,
                    "action_type": act.action_type,
                    "state": new_state.value,
                },
                timestamp=now,
            )
        return actions

    def evaluate(
        self, threats: dict[str, ZoneThreat], now: float
    ) -> tuple[DefenceState, list[CountermeasureAction]]:
        """Evaluate current zone threats and apply state transitions if warranted."""
        if self._manual_lock:
            return self._state, []

        if not threats:
            return self._state, []

        ranked = sorted(threats.values(), key=lambda t: t.score, reverse=True)
        peak = ranked[0]
        max_score = peak.score
        any_corroborated = any(t.corroborated for t in ranked)
        any_high_priority = any(
            bool(t.active_modalities & HIGH_PRIORITY_MODALITIES) and t.score >= 0.60
            for t in ranked
        )
        hot_zones = [t.zone_id for t in ranked if t.score >= self.thresholds.vigilant_enter]
        if not hot_zones:
            hot_zones = [peak.zone_id]

        dwell = now - self._state_entered_at
        th = self.thresholds

        if self._state == DefenceState.STANDBY:
            if max_score >= th.lockdown_enter and (peak.corroborated or any_high_priority):
                return DefenceState.LOCKDOWN, self._transition(
                    DefenceState.LOCKDOWN, now, "immediate_critical_threat", hot_zones
                )
            if max_score >= th.elevated_enter or (
                any_corroborated and max_score >= th.elevated_corroborated_enter
            ):
                return DefenceState.ELEVATED, self._transition(
                    DefenceState.ELEVATED, now, "elevated_threat_detected", hot_zones
                )
            if max_score >= th.vigilant_enter:
                return DefenceState.VIGILANT, self._transition(
                    DefenceState.VIGILANT, now, "initial_anomaly", hot_zones
                )

        elif self._state == DefenceState.VIGILANT:
            if max_score >= th.lockdown_enter and (peak.corroborated or any_high_priority):
                return DefenceState.LOCKDOWN, self._transition(
                    DefenceState.LOCKDOWN, now, "critical_escalation", hot_zones
                )
            if max_score >= th.elevated_enter or (
                any_corroborated and max_score >= th.elevated_corroborated_enter
            ):
                return DefenceState.ELEVATED, self._transition(
                    DefenceState.ELEVATED, now, "corroborated_or_high_score", hot_zones
                )
            if max_score < th.vigilant_exit and dwell >= th.vigilant_min_dwell_sec:
                return DefenceState.STANDBY, self._transition(
                    DefenceState.STANDBY, now, "threat_dissipated", []
                )

        elif self._state == DefenceState.ELEVATED:
            if max_score >= th.lockdown_enter and (peak.corroborated or any_high_priority):
                return DefenceState.LOCKDOWN, self._transition(
                    DefenceState.LOCKDOWN, now, "breach_confirmed", hot_zones
                )
            if max_score < th.elevated_exit and dwell >= th.elevated_min_dwell_sec:
                return DefenceState.VIGILANT, self._transition(
                    DefenceState.VIGILANT, now, "deescalating_to_vigilant", hot_zones
                )

        elif self._state == DefenceState.LOCKDOWN:
            if max_score < th.lockdown_exit and dwell >= th.lockdown_min_dwell_sec:
                return DefenceState.RECOVERY, self._transition(
                    DefenceState.RECOVERY, now, "lockdown_cooldown_complete", hot_zones
                )

        elif self._state == DefenceState.RECOVERY:
            if max_score >= th.elevated_corroborated_enter and (
                any_corroborated or any_high_priority
            ):
                return DefenceState.LOCKDOWN, self._transition(
                    DefenceState.LOCKDOWN, now, "relapse_during_recovery", hot_zones
                )
            if max_score < th.recovery_exit and dwell >= th.recovery_hold_sec:
                return DefenceState.STANDBY, self._transition(
                    DefenceState.STANDBY, now, "recovery_verified", []
                )

        return self._state, []

    def manual_override(
        self,
        target_state: DefenceState,
        operator_id: str,
        reason: str,
        now: float,
        lock: bool = False,
        zones: list[str] | None = None,
    ) -> list[CountermeasureAction]:
        """Force an operator-authenticated state transition and optional hold lock."""
        self._manual_lock = lock
        self.ledger.record(
            "MANUAL_OVERRIDE",
            {
                "operator_id": operator_id,
                "target_state": target_state.value,
                "reason": reason,
                "lock": lock,
            },
            timestamp=now,
        )
        return self._transition(
            target_state,
            now,
            f"manual_override:{operator_id}:{reason}",
            zones or ["ALL"],
        )

    def release_manual_lock(self, operator_id: str, now: float) -> None:
        """Release a manual state hold so automated evaluation resumes."""
        self._manual_lock = False
        self.ledger.record(
            "MANUAL_LOCK_RELEASED",
            {"operator_id": operator_id},
            timestamp=now,
        )
