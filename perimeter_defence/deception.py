"""Predictive active-deception engine that lures intruders away from critical zones."""

from __future__ import annotations

from dataclasses import dataclass

from .models import DefenceState, ZoneConfig, ZoneThreat


@dataclass(frozen=True)
class DeceptionDirective:
    """Active counter-deception action targeting a sacrificial lure zone."""

    lure_zone_id: str
    protected_zone_id: str
    directive_type: str
    description: str
    timestamp: float


class ActiveDeceptionEngine:
    """Predicts likely intruder next-hop targets and deploys decoy containment lures."""

    def __init__(self, zones: dict[str, ZoneConfig]) -> None:
        self.zones = dict(zones)
        self._deployed_lures: set[str] = set()
        self.directives: list[DeceptionDirective] = []

    def evaluate(
        self,
        state: DefenceState,
        threats: dict[str, ZoneThreat],
        now: float,
    ) -> list[DeceptionDirective]:
        """Deploy sacrificial lure directives when state is ELEVATED or LOCKDOWN."""
        if state not in {DefenceState.ELEVATED, DefenceState.LOCKDOWN}:
            if state == DefenceState.STANDBY:
                self._deployed_lures.clear()
            return []

        if not threats:
            return []

        hot_zone = max(threats.values(), key=lambda t: t.score)
        if hot_zone.score < 0.45:
            return []

        hot_cfg = self.zones.get(hot_zone.zone_id)
        if hot_cfg is None or not hot_cfg.adjacent_zones:
            return []

        # Identify highest-criticality adjacent zone (the likely real target)
        adj_configs = [
            self.zones[z] for z in hot_cfg.adjacent_zones if z in self.zones
        ]
        if not adj_configs:
            return []

        protected_target = max(adj_configs, key=lambda z: z.criticality)
        # Pick lowest-criticality adjacent zone as sacrificial lure (or hot_zone if only 1)
        lure_candidates = [z for z in adj_configs if z.zone_id != protected_target.zone_id]
        lure_zone = (
            min(lure_candidates, key=lambda z: z.criticality)
            if lure_candidates
            else hot_cfg
        )

        if lure_zone.zone_id in self._deployed_lures:
            return []

        self._deployed_lures.add(lure_zone.zone_id)
        directive = DeceptionDirective(
            lure_zone_id=lure_zone.zone_id,
            protected_zone_id=protected_target.zone_id,
            directive_type="HONEYPOT_CORRIDOR_LURE",
            description=(
                f"Emit decoy access beacon in {lure_zone.zone_id} while hard-sealing "
                f"high-criticality target {protected_target.zone_id}"
            ),
            timestamp=now,
        )
        self.directives.append(directive)
        return [directive]
