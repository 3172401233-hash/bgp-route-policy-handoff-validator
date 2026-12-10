"""Invariant checks and evidence collection for one simulation run."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from .model import CheckResult
from .topology import (
    AGGREGATE_MEMBERS,
    CRITICAL_PREFIXES,
    NEW_DESTINATION_IPS,
    SAFE_IP,
    SAFE_PREFIX,
    TIMELINE,
    WITHDRAWN_PREFIXES,
    NODES,
)
from .simulator import Simulation


def _final_path_sweep(sim: Simulation) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    loops: list[dict[str, Any]] = []
    holes: list[dict[str, Any]] = []
    destinations = dict(NEW_DESTINATION_IPS)
    destinations[SAFE_PREFIX] = SAFE_IP
    for router_id in NODES:
        if router_id == "U1":
            continue
        for prefix in CRITICAL_PREFIXES:
            ip = destinations[prefix]
            ok, reason, path, matched = sim.forward(router_id, ip)
            evidence = {
                "router": router_id,
                "prefix": prefix,
                "destination": ip,
                "reason": reason,
                "path": list(path),
                "matchedPrefix": matched,
            }
            if not ok and reason == "loop":
                loops.append(evidence)
            elif not ok:
                holes.append(evidence)
    return loops, holes


def _unstable_safe_flows(sim: Simulation) -> list[dict[str, Any]]:
    paths: dict[str, set[tuple[str, ...]]] = defaultdict(set)
    for outcome in sim.safe_outcomes:
        paths[outcome.flow_id].add(outcome.path)
    unstable = []
    for flow_id, observed in sorted(paths.items()):
        if len(observed) > 1:
            unstable.append({"flowId": flow_id, "paths": [list(path) for path in observed]})
    return unstable


def _aggregation_consistency(sim: Simulation) -> dict[str, Any]:
    mismatches: list[dict[str, Any]] = []
    comparisons = 0

    for router_id, router in sim.routers.items():
        if router_id == "U1":
            continue
        for aggregate_prefix, member_prefixes in AGGREGATE_MEMBERS.items():
            aggregate_route = router.loc_rib.get(aggregate_prefix)
            if aggregate_route is None:
                mismatches.append({
                    "router": router_id,
                    "aggregatePrefix": aggregate_prefix,
                    "reason": "aggregate-route-missing",
                })
                continue

            for member_prefix in member_prefixes:
                member_route = router.loc_rib.get(member_prefix)
                comparisons += 1
                if member_route is None:
                    mismatches.append({
                        "router": router_id,
                        "aggregatePrefix": aggregate_prefix,
                        "memberPrefix": member_prefix,
                        "reason": "member-route-missing",
                        "aggregateRoot": aggregate_route.root,
                    })
                    continue

                if (
                    aggregate_route.root != member_route.root
                    or aggregate_route.next_hop != member_route.next_hop
                    or aggregate_route.path != member_route.path
                ):
                    mismatches.append({
                        "router": router_id,
                        "aggregatePrefix": aggregate_prefix,
                        "memberPrefix": member_prefix,
                        "reason": "path-choice-diverged",
                        "aggregate": {
                            "root": aggregate_route.root,
                            "nextHop": aggregate_route.next_hop,
                            "path": list(aggregate_route.path),
                            "policyGen": aggregate_route.policy_gen,
                        },
                        "member": {
                            "root": member_route.root,
                            "nextHop": member_route.next_hop,
                            "path": list(member_route.path),
                            "policyGen": member_route.policy_gen,
                        },
                    })

    return {"comparisons": comparisons, "mismatches": mismatches}


def build_checks(sim: Simulation, replay_stable: bool = True) -> list[CheckResult]:
    limits = sim.limits
    loops, holes = _final_path_sweep(sim)
    traffic = sim.traffic_summary()
    resources = sim.resource_summary()
    aggregation_consistency = _aggregation_consistency(sim)

    resurrected: list[dict[str, Any]] = []
    for prefix in WITHDRAWN_PREFIXES:
        for router_id, router in sim.routers.items():
            route = router.loc_rib.get(prefix)
            if route is not None and not route.withdrawn:
                resurrected.append({
                    "router": router_id,
                    "prefix": prefix,
                    "routeId": route.identity(),
                    "version": route.version,
                    "policyGen": route.policy_gen,
                })

    final_mixed: list[dict[str, Any]] = []
    nonempty_quarantine: list[dict[str, Any]] = []
    for router_id, router in sim.routers.items():
        for prefix, route in router.loc_rib.items():
            if route.fallback or route.pinned:
                continue
            if route.policy_gen is not None and route.policy_gen != router.policy_gen:
                final_mixed.append({
                    "router": router_id,
                    "prefix": prefix,
                    "routeGen": route.policy_gen,
                    "routerGen": router.policy_gen,
                })
        for peer, table in router.quarantine.items():
            if table:
                nonempty_quarantine.append({"router": router_id, "peer": peer,
                                            "entries": len(table)})

    stale_events = sum(int(event.get("count", 0)) for event in TIMELINE
                       if event["kind"] == "stale-injection")
    first_disruption_at = min(int(event["at"]) for event in TIMELINE)
    critical_fault_at = 3000  # RT1 restart-down, the first infrastructure fault
    last_stale_at = max(int(event["at"]) for event in TIMELINE
                        if event["kind"] == "stale-injection")
    convergence_after_first = max(0, sim.last_rib_change_at - first_disruption_at)

    unstable_safe = _unstable_safe_flows(sim)
    safe_throughput_ratio = (
        sim.safe_sent - sim.safe_lost
    ) / sim.safe_sent if sim.safe_sent else 1.0

    checks = [
        CheckResult(
            "INV-1",
            "deterministic single best path per destination",
            replay_stable
            and all(
                len(router.loc_rib) == len(set(router.loc_rib))
                for router in sim.routers.values()
            )
            and not aggregation_consistency["mismatches"],
            {
                "orderDependent": [],
                "replayStable": replay_stable,
                "finalSignature": sim.final_signature,
                "aggregationConsistency": aggregation_consistency,
            },
        ),
        CheckResult(
            "INV-2",
            "loop-free forwarding for every destination",
            not loops and sim.loop_packets == 0,
            {
                "finalSweepLoops": loops,
                "sampledLoopPackets": sim.loop_packets,
            },
        ),
        CheckResult(
            "INV-3",
            "no blackhole for any destination",
            not holes and sim.lost == 0 and sim.blackhole_packets == 0
            and sim.upstream_blackhole_packets == 0,
            {
                "finalSweepHoles": holes,
                "sampledBlackholes": sim.blackhole_packets,
                "sampledUpstreamBlackholes": sim.upstream_blackhole_packets,
            },
        ),
        CheckResult(
            "INV-4",
            "withdrawn routes never re-enter the RIB",
            not resurrected and sim.mechanisms["rejectedStale"] == stale_events,
            {
                "resurrected": resurrected,
                "staleUpdatesRejected": sim.mechanisms["rejectedStale"],
                "expectedStaleUpdates": stale_events,
            },
        ),
        CheckResult(
            "INV-5",
            "no old/new policy mixing across reflector levels",
            sim.mechanisms["genMixedInstalls"] == 0
            and sim.mechanisms["exportGenMismatches"] == 0
            and not final_mixed and not nonempty_quarantine,
            {
                "genMixedInstalls": sim.mechanisms["genMixedInstalls"],
                "exportGenMismatches": sim.mechanisms["exportGenMismatches"],
                "finalMixed": final_mixed,
                "quarantinedUpdates": sim.mechanisms["quarantined"],
                "fallbackInstalls": sim.mechanisms["fallbackInstalls"],
                "nonemptyQuarantine": nonempty_quarantine,
            },
        ),
        CheckResult(
            "INV-6",
            "convergence within 8000ms",
            convergence_after_first <= limits.convergence_ms,
            {
                "lastRibChangeAt": sim.last_rib_change_at,
                "afterLastDisruptionMs": sim.last_rib_change_at - last_stale_at,
                "afterFirstFailureMs": sim.last_rib_change_at - critical_fault_at,
                "convergenceAfterFirstDisruptionMs": convergence_after_first,
                "limitMs": limits.convergence_ms,
                "ribChanges": sim.rib_changes,
            },
        ),
        CheckResult(
            "INV-7",
            "traffic loss below 0.1%",
            traffic["lossRatio"] < limits.loss_ratio,
            {
                "sent": traffic["sent"],
                "lost": traffic["lost"],
                "ratio": traffic["lossRatio"],
                "limitRatio": limits.loss_ratio,
            },
        ),
        CheckResult(
            "INV-8",
            "control-plane resource bounds",
            resources["cpuPerWindowMax"] <= limits.cpu_per_window
            and resources["pendingUpdatesMax"] <= limits.pending_updates
            and resources["memoryBytesMax"] <= limits.memory_bytes,
            {
                "cpuPerWindow": {
                    "max": resources["cpuPerWindowMax"],
                    "cap": limits.cpu_per_window,
                },
                "pendingUpdates": {
                    "max": resources["pendingUpdatesMax"],
                    "cap": limits.pending_updates,
                },
                "memoryBytes": {
                    "max": resources["memoryBytesMax"],
                    "cap": limits.memory_bytes,
                },
            },
        ),
        CheckResult(
            "INV-9",
            "unaffected prefixes keep stable path and throughput",
            sim.safe_lost == 0 and not unstable_safe
            and safe_throughput_ratio >= 0.999,
            {
                "unstableFlows": unstable_safe,
                "safePackets": sim.safe_sent,
                "safeLost": sim.safe_lost,
                "throughputRatio": safe_throughput_ratio,
                "prefix": SAFE_PREFIX,
            },
        ),
    ]
    return checks
