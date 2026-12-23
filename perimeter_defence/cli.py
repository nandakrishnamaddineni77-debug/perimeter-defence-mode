"""Command-line interface for running Perimeter Defence Mode simulations."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .simulator import SimulationResult, run_scenario

SCENARIOS = ("wildlife", "breach", "jamming", "spoof")


def _format_text(result: SimulationResult) -> str:
    lines = [
        f"=== Scenario: {result.scenario.upper()} ===",
        f"States visited : {' -> '.join(s.value for s in result.states_visited)}",
        f"Final state    : {result.final_state.value}",
        f"Total actions  : {result.total_actions}",
        f"Spoof alerts   : {result.spoof_alerts}",
        f"Deception lures: {result.deception_lures}",
        f"Audit chain    : {'VALID' if result.audit_valid else 'INVALID'} ({result.audit_entries} entries)",
        "Timeline:",
    ]
    for step in result.steps:
        corr = "CORR" if step.corroborated else "----"
        lines.append(
            f"  t={step.timestamp:6.1f}s | {step.state.value:<8} | "
            f"peak={step.peak_zone:<12} ({step.peak_score:.3f}) [{corr}] | "
            f"actions={step.actions_triggered}"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="perimeter-defence",
        description="Run Smart Perimeter Defence Mode simulations and verify audit chains.",
    )
    parser.add_argument(
        "--scenario",
        choices=(*SCENARIOS, "all"),
        default="all",
        help="Scenario to execute (default: all)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON summary",
    )
    parser.add_argument(
        "--export-audit",
        type=Path,
        default=None,
        help="Write the last scenario's SHA-256 audit ledger JSON to this path",
    )
    args = parser.parse_args(argv)

    targets = SCENARIOS if args.scenario == "all" else (args.scenario,)
    results = [run_scenario(name) for name in targets]

    if args.export_audit is not None and results:
        args.export_audit.write_text(results[-1].ledger.export_json(), encoding="utf-8")

    if args.json:
        payload = [
            {
                "scenario": r.scenario,
                "final_state": r.final_state.value,
                "states_visited": [s.value for s in r.states_visited],
                "total_actions": r.total_actions,
                "spoof_alerts": r.spoof_alerts,
                "deception_lures": r.deception_lures,
                "audit_valid": r.audit_valid,
                "audit_entries": r.audit_entries,
            }
            for r in results
        ]
        print(json.dumps(payload, indent=2))
    else:
        print("\n\n".join(_format_text(r) for r in results))

    return 0 if all(r.audit_valid for r in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
