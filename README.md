# Smart Perimeter Defence Mode

An original, zero-dependency Python implementation of an **Adaptive Smart Perimeter Defence Mode** system featuring multi-modal sensor fusion, a hysteresis-driven escalation state machine, zone-aware countermeasures, and a tamper-evident SHA-256 hash-chained audit ledger.

## Key Features

- **Multi-Modal Sensor Fusion (`perimeter_defence/fusion.py`)**:
  - **Gated EWMA Baseline**: Tracks per-sensor normal activity and resists baseline poisoning by gating updates during high-amplitude spikes.
  - **Temporal Exponential Decay**: Signals decay naturally over a configurable half-life so transient noise does not accumulate indefinitely.
  - **Cross-Modal Corroboration**: Independent modalities (e.g., `MOTION` + `THERMAL` or `ACCESS_DOOR`) within a corroboration window boost confidence non-linearly.
  - **Spatial Spillover**: Adjacent zones propagate attenuated threat awareness across the perimeter topology.
- **Hysteresis State Machine (`perimeter_defence/state_machine.py`)**:
  - States: `STANDBY` → `VIGILANT` → `ELEVATED` → `LOCKDOWN` → `RECOVERY`.
  - Asymmetric enter/exit thresholds and minimum dwell-time guards prevent state flapping.
  - Supports operator-authenticated manual overrides and state holds.
- **Zone-Aware Countermeasure Orchestrator (`perimeter_defence/countermeasures.py`)**:
  - Dispatches graduated actions per state (`BOOST_TELEMETRY`, `ACTIVATE_FLOODLIGHTS`, `CHALLENGE_ACCESS`, `MAGLOCK_SEAL`, `FORENSIC_SNAPSHOT`, `ISOLATE_EXTERNAL_IO`) with pluggable handler hooks.
- **Tamper-Evident Audit Ledger (`perimeter_defence/audit.py`)**:
  - Append-only SHA-256 hash chain recording every initialization, state transition, countermeasure, spoof alert, deception lure, and manual override, with full chain verification.
- **Topological Spoofing & Credential-Relay Detector (`perimeter_defence/spoofing.py`)**:
  - Computes all-pairs shortest hop distances across the zone graph to flag physically impossible transit jumps (`IMPOSSIBLE_TRANSIT`) and uncorroborated door badge triggers lacking physical motion/thermal presence (`CREDENTIAL_RELAY`).
- **Predictive Active-Deception Engine (`perimeter_defence/deception.py`)**:
  - Instead of purely passive locking, predicts the highest-criticality adjacent target during `ELEVATED`/`LOCKDOWN` and deploys sacrificial decoy lures (`HONEYPOT_CORRIDOR_LURE`) in lower-criticality adjacent zones.

## Quick Start

```bash
# Run all built-in simulation scenarios
python -m perimeter_defence.cli --scenario all

# Run a specific scenario in JSON mode and export the audit ledger
python -m perimeter_defence.cli --scenario breach --json --export-audit audit.json

# Run the unit test suite
python -m unittest discover -s tests -v
```

## Project Structure

```text
perimeter-defence-mode/
├── perimeter_defence/
│   ├── __init__.py
│   ├── audit.py            # SHA-256 hash-chained audit ledger
│   ├── cli.py              # Command-line simulation runner
│   ├── countermeasures.py  # Graduated zone countermeasure orchestrator
│   ├── deception.py        # Predictive active-deception lure engine
│   ├── fusion.py           # Gated EWMA + decay + spatial/cross-modal fusion
│   ├── models.py           # Core dataclasses and enums
│   ├── simulator.py        # Wildlife, breach, jamming, and spoof scenarios
│   ├── spoofing.py         # Topological impossible-transit & relay detector
│   └── state_machine.py    # Hysteresis Defence Mode controller
├── tests/
│   ├── test_audit.py
│   ├── test_fusion.py
│   ├── test_simulator.py
│   ├── test_spoofing_deception.py
│   └── test_state_machine.py
└── pyproject.toml
```
