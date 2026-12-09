"""Public scenario runner and multi-seed acceptance campaign."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from .model import Limits
from .simulator import Simulation
from .topology import SCENARIO_ID, TIMELINE
from .verifier import build_checks


def run_simulation(seed: int = 7, mitigation: bool = True,
                   limits: Limits | None = None) -> Simulation:
    return Simulation(seed=seed, mitigation=mitigation, limits=limits).run()


def _limits_dict(limits: Limits) -> dict[str, int | float]:
    return {
        "convergenceMs": limits.convergence_ms,
        "lossRatio": limits.loss_ratio,
        "cpuPerWindow": limits.cpu_per_window,
        "cpuWindowMs": limits.cpu_window_ms,
        "pendingUpdates": limits.pending_updates,
        "memoryBytes": limits.memory_bytes,
    }


def run_scenario(seed: int = 7, mitigation: bool = True,
                 limits: Limits | None = None, replay: bool = True) -> dict[str, Any]:
    limits = limits or Limits()
    sim = run_simulation(seed=seed, mitigation=mitigation, limits=limits)
    replay_stable = True
    if replay:
        replay_sim = run_simulation(seed=seed, mitigation=mitigation, limits=limits)
        replay_stable = replay_sim.final_signature == sim.final_signature

    checks = build_checks(sim, replay_stable=replay_stable)
    traffic = sim.traffic_summary()
    resources = sim.resource_summary()
    passed = all(check.passed for check in checks)

    report: dict[str, Any] = {
        "tool": "bgp-route-policy-handoff-validator",
        "scenario": SCENARIO_ID,
        "seed": seed,
        "mitigation": mitigation,
        "generatedAt": datetime.now(timezone.utc).isoformat(),
        "limits": _limits_dict(limits),
        "converged": {
            "lastRibChangeAt": sim.last_rib_change_at,
            "ribChanges": sim.rib_changes,
            "disruptions": [
                {"at": int(event["at"]), "label": str(event["label"])}
                for event in TIMELINE
            ],
        },
        "traffic": {
            key: traffic[key]
            for key in ("sent", "lost", "loops", "blackholes",
                        "upstreamBlackholes", "lossRatio")
        },
        "unaffectedTraffic": {
            "prefix": "203.0.113.0/24",
            "sent": traffic["safeSent"],
            "lost": traffic["safeLost"],
            "lossRatio": traffic["safeLost"] / traffic["safeSent"]
            if traffic["safeSent"] else 0.0,
        },
        "mechanisms": dict(sim.mechanisms),
        "resources": {
            "cpuPerWindowMax": resources["cpuPerWindowMax"],
            "pendingUpdatesMax": resources["pendingUpdatesMax"],
            "memoryBytesMax": resources["memoryBytesMax"],
        },
        "checks": [check.as_dict() for check in checks],
        "pass": passed,
    }
    return report


def _negative_evidence(report: dict[str, Any]) -> dict[str, Any]:
    by_id = {check["id"]: check for check in report["checks"]}
    return {
        "pass": report["pass"],
        "failedChecks": [check["id"] for check in report["checks"] if not check["pass"]],
        "loops": report["traffic"]["loops"],
        "blackholes": report["traffic"]["blackholes"],
        "lost": report["traffic"]["lost"],
        "resurrected": by_id["INV-4"]["details"]["resurrected"],
        "finalMixed": by_id["INV-5"]["details"]["finalMixed"],
    }


def run_acceptance(seeds: tuple[int, ...] = (7, 11, 23, 76338)) -> dict[str, Any]:
    safe_reports = [run_scenario(seed=seed, mitigation=True, replay=False) for seed in seeds]
    legacy_report = run_scenario(seed=7, mitigation=False, replay=False)
    negative = _negative_evidence(legacy_report)
    safe_all = all(report["pass"] for report in safe_reports)
    negative_detected = (
        not legacy_report["pass"]
        and bool(negative["failedChecks"])
        and (
            negative["loops"] > 0
            or negative["blackholes"] > 0
            or negative["lost"] > 0
            or negative["resurrected"]
            or negative["finalMixed"]
        )
    )
    overall = safe_all and negative_detected
    return {
        "tool": "bgp-route-policy-handoff-validator",
        "scenario": SCENARIO_ID,
        "generatedAt": datetime.now(timezone.utc).isoformat(),
        "seeds": list(seeds),
        "pass": overall,
        "gates": {
            "allSafeSeedsPass": safe_all,
            "legacyPathologiesDetected": negative_detected,
            "overall": overall,
        },
        "safeReports": safe_reports,
        "legacyBaseline": {
            "report": legacy_report,
            "evidence": negative,
        },
    }
