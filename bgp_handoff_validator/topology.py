"""Topology, prefix plan, traffic flows and exact incident timeline."""

from __future__ import annotations

from .model import Flow


SCENARIO_ID = "policy-handoff-aggregation-rr-restart-rollback"

NODES: dict[str, dict[str, str]] = {
    "U1": {"tier": "upstream", "role": "upstream-origin"},
    "BR1": {"tier": "border", "role": "border-router"},
    "BR2": {"tier": "border", "role": "border-router"},
    "RT1": {"tier": "reflector-core", "role": "route-reflector"},
    "RT2": {"tier": "reflector-core", "role": "route-reflector"},
    "RL1": {"tier": "reflector-agg", "role": "aggregation-reflector"},
    "RL2": {"tier": "reflector-agg", "role": "aggregation-reflector"},
    "E1": {"tier": "edge", "role": "edge-router"},
    "E2": {"tier": "edge", "role": "edge-router"},
    "E3": {"tier": "edge", "role": "edge-router"},
    "E4": {"tier": "edge", "role": "edge-router"},
}

# Each tuple is (router_a, router_b, deterministic link delay in ms).  Every
# physical adjacency is also a modeled BGP session in this validator.
LINKS: tuple[tuple[str, str, int], ...] = (
    ("U1", "BR1", 10),
    ("U1", "BR2", 12),
    ("BR1", "BR2", 30),
    ("BR1", "RT1", 18),
    ("BR1", "RT2", 22),
    ("BR2", "RT1", 20),
    ("BR2", "RT2", 16),
    ("RT1", "RT2", 25),
    ("RT1", "RL1", 14),
    ("RT1", "RL2", 24),
    ("RT2", "RL1", 26),
    ("RT2", "RL2", 18),
    ("RL1", "RL2", 28),
    ("RL1", "E1", 8),
    ("RL1", "E2", 9),
    ("RL2", "E3", 10),
    ("RL2", "E4", 11),
)

PEERS: dict[str, dict[str, int]] = {node: {} for node in NODES}
for _left, _right, _delay in LINKS:
    PEERS[_left][_right] = _delay
    PEERS[_right][_left] = _delay


SAFE_PREFIX = "203.0.113.0/24"
SAFE_IP = "203.0.113.10"

# Old aggregation plan still being propagated when the handoff starts.
LEGACY_AGG = "172.16.0.0/16"
LEGACY_SPECS: tuple[str, ...] = (
    "172.16.1.0/24",
    "172.16.2.0/24",
    "172.16.3.0/24",
    "172.16.4.0/24",
)
WITHDRAWN_PREFIXES: tuple[str, ...] = (LEGACY_AGG, *LEGACY_SPECS)

# New aggregation plan introduced at the aggregation-adjustment event.
NEW_AGG = "10.0.0.0/20"
NEW_SPECS: tuple[str, ...] = (
    "10.0.1.0/24",
    "10.0.2.0/24",
    "10.0.3.0/24",
    "10.0.4.0/24",
)
NEW_DESTINATION_IPS: dict[str, str] = {
    NEW_AGG: "10.0.0.10",
    NEW_SPECS[0]: "10.0.1.10",
    NEW_SPECS[1]: "10.0.2.10",
    NEW_SPECS[2]: "10.0.3.10",
    NEW_SPECS[3]: "10.0.4.10",
}
CRITICAL_PREFIXES: tuple[str, ...] = (NEW_AGG, *NEW_SPECS, SAFE_PREFIX)
AGGREGATE_MEMBERS: dict[str, tuple[str, ...]] = {NEW_AGG: NEW_SPECS}
ALL_ORIGIN_PREFIXES: tuple[str, ...] = (
    *WITHDRAWN_PREFIXES,
    NEW_AGG,
    *NEW_SPECS,
    SAFE_PREFIX,
)

# Eight critical flows * 722 ten-millisecond samples = 5,776 packets.
FLOWS: tuple[Flow, ...] = (
    Flow("flow-agg-E1", "E1", NEW_DESTINATION_IPS[NEW_AGG], "aggregate"),
    Flow("flow-agg-E2", "E2", NEW_DESTINATION_IPS[NEW_AGG], "aggregate"),
    Flow("flow-agg-E3", "E3", NEW_DESTINATION_IPS[NEW_AGG], "aggregate"),
    Flow("flow-agg-E4", "E4", NEW_DESTINATION_IPS[NEW_AGG], "aggregate"),
    Flow("flow-spec1-E1", "E1", NEW_DESTINATION_IPS[NEW_SPECS[0]], "specific"),
    Flow("flow-spec2-E2", "E2", NEW_DESTINATION_IPS[NEW_SPECS[1]], "specific"),
    Flow("flow-spec3-E3", "E3", NEW_DESTINATION_IPS[NEW_SPECS[2]], "specific"),
    Flow("flow-spec4-E4", "E4", NEW_DESTINATION_IPS[NEW_SPECS[3]], "specific"),
)

SAFE_FLOWS: tuple[Flow, ...] = tuple(
    Flow(f"flow-safe-{edge}", edge, SAFE_IP, "unaffected")
    for edge in ("E1", "E2", "E3", "E4")
)


POLICY_ATTRIBUTES: dict[int, dict[str, object]] = {
    1: {
        "local_pref": 100,
        "communities": ("policy-gen:1", "aggregation:legacy", "anchor:BR1"),
        "anchor": "BR1",
    },
    2: {
        "local_pref": 200,
        "communities": ("policy-gen:2", "aggregation:new", "anchor:BR2"),
        "anchor": "BR2",
    },
}

# Generation-neutral emergency paths.  These are local protected routes, not
# cross-generation BGP advertisements.  They keep a destination reachable while
# mismatched updates are quarantined.
FALLBACK_PATHS: dict[str, tuple[str, tuple[str, ...]]] = {
    "E1": ("RL1", ("RL1", "RT1", "BR1", "U1")),
    "E2": ("RL1", ("RL1", "RT1", "BR1", "U1")),
    "E3": ("RL2", ("RL2", "RT2", "BR1", "U1")),
    "E4": ("RL2", ("RL2", "RT2", "BR1", "U1")),
    "RL1": ("RT1", ("RT1", "BR1", "U1")),
    "RL2": ("RT2", ("RT2", "BR1", "U1")),
    "RT1": ("BR1", ("BR1", "U1")),
    "RT2": ("BR1", ("BR1", "U1")),
    "BR1": ("U1", ("U1",)),
    "BR2": ("U1", ("U1",)),
}

# The unaffected prefix is pinned to a path that never traverses RT1, so the
# RT1 restart and policy/aggregation churn cannot change its forwarding path.
SAFE_PIN_NEXT_HOP: dict[str, str] = {
    "E1": "RL1",
    "E2": "RL1",
    "E3": "RL2",
    "E4": "RL2",
    "RL1": "RT2",
    "RL2": "RT2",
    "RT1": "BR2",
    "RT2": "BR2",
    "BR1": "U1",
    "BR2": "U1",
    "U1": "U1",
}
SAFE_PIN_PATH: dict[str, tuple[str, ...]] = {
    "E1": ("RL1", "RT2", "BR2", "U1"),
    "E2": ("RL1", "RT2", "BR2", "U1"),
    "E3": ("RL2", "RT2", "BR2", "U1"),
    "E4": ("RL2", "RT2", "BR2", "U1"),
    "RL1": ("RT2", "BR2", "U1"),
    "RL2": ("RT2", "BR2", "U1"),
    "RT1": ("BR2", "U1"),
    "RT2": ("BR2", "U1"),
    "BR1": ("U1",),
    "BR2": ("U1",),
    "U1": ("U1",),
}


TIMELINE: tuple[dict[str, object], ...] = (
    {"at": 1000, "kind": "policy-gen2", "target": "BR1", "label": "policy-gen2:BR1"},
    {"at": 1400, "kind": "policy-gen2", "target": "BR2", "label": "policy-gen2:BR2"},
    {"at": 1800, "kind": "policy-gen2", "target": "RT1", "label": "policy-gen2:RT1"},
    {"at": 2000, "kind": "aggregation-adjustment", "target": "cluster",
     "label": "aggregation-adjustment"},
    {"at": 2200, "kind": "policy-gen2", "target": "RT2", "label": "policy-gen2:RT2"},
    {"at": 2600, "kind": "policy-gen2", "target": "RL1", "label": "policy-gen2:RL1"},
    {"at": 2800, "kind": "policy-gen2", "target": "RL2", "label": "policy-gen2:RL2"},
    {"at": 3000, "kind": "rr-restart-down", "target": "RT1",
     "label": "rr-restart:RT1:down"},
    {"at": 3400, "kind": "policy-gen2", "target": "E1", "label": "policy-gen2:E1"},
    {"at": 3600, "kind": "policy-gen2", "target": "E2", "label": "policy-gen2:E2"},
    {"at": 3600, "kind": "upstream-withdraw", "target": "U1",
     "label": "upstream-withdraw:U1"},
    {"at": 3800, "kind": "policy-gen2", "target": "E3", "label": "policy-gen2:E3"},
    {"at": 4000, "kind": "policy-gen2", "target": "E4", "label": "policy-gen2:E4"},
    {"at": 4200, "kind": "rr-restart-up", "target": "RT1",
     "label": "rr-restart:RT1:up"},
    {"at": 4400, "kind": "stale-injection", "target": "RT1", "count": 3,
     "label": "stale-injection:1"},
    {"at": 5000, "kind": "policy-rollback-gen1", "target": "BR1",
     "label": "policy-rollback-gen1:BR1"},
    {"at": 5300, "kind": "policy-rollback-gen1", "target": "BR2",
     "label": "policy-rollback-gen1:BR2"},
    {"at": 5600, "kind": "policy-rollback-gen1", "target": "RT1",
     "label": "policy-rollback-gen1:RT1"},
    {"at": 5600, "kind": "policy-rollback-gen1", "target": "RT2",
     "label": "policy-rollback-gen1:RT2"},
    {"at": 5800, "kind": "policy-rollback-gen1", "target": "RL1",
     "label": "policy-rollback-gen1:RL1"},
    {"at": 5800, "kind": "policy-rollback-gen1", "target": "RL2",
     "label": "policy-rollback-gen1:RL2"},
    {"at": 6000, "kind": "policy-rollback-gen1", "target": "E1",
     "label": "policy-rollback-gen1:E1"},
    {"at": 6100, "kind": "policy-rollback-gen1", "target": "E2",
     "label": "policy-rollback-gen1:E2"},
    {"at": 6200, "kind": "policy-rollback-gen1", "target": "E3",
     "label": "policy-rollback-gen1:E3"},
    {"at": 6300, "kind": "policy-rollback-gen1", "target": "E4",
     "label": "policy-rollback-gen1:E4"},
    {"at": 6600, "kind": "stale-injection", "target": "RT2", "count": 2,
     "label": "stale-injection:2"},
)
