"""Deterministic discrete-event BGP handoff simulator."""

from __future__ import annotations

import hashlib
import heapq
import random
from dataclasses import dataclass
from typing import Any

from .model import Limits, PacketOutcome, Route
from .prefix import ip_int, longest_match
from .router import Router
from .topology import (
    ALL_ORIGIN_PREFIXES,
    FLOWS,
    LEGACY_AGG,
    NEW_AGG,
    NEW_SPECS,
    SAFE_FLOWS,
    TIMELINE,
    WITHDRAWN_PREFIXES,
    PEERS,
)


WITHDRAW_VERSION = 900


@dataclass
class Message:
    target: str
    from_peer: str
    route: Route
    message_id: int = 0


class Simulation:
    def __init__(self, seed: int = 7, mitigation: bool = True,
                 limits: Limits | None = None) -> None:
        self.seed = seed
        self.safe = mitigation
        self.limits = limits or Limits()
        self.now = 0
        self._sequence = 0
        self._heap: list[tuple[int, int, str, Any]] = []
        self.rng = random.Random(seed)

        self.routers: dict[str, Router] = {
            node_id: Router(self, node_id) for node_id in PEERS
        }
        self.mechanisms: dict[str, int] = {
            "rejectedStale": 0,
            "quarantined": 0,
            "fallbackInstalls": 0,
            "genMixedInstalls": 0,
            "exportGenMismatches": 0,
            "bestChanges": 0,
        }
        self.rib_changes = 0
        self.last_rib_change_at = 0

        self.pending_updates = 0
        self.pending_updates_max = 0
        self.cpu_windows: dict[int, int] = {}
        self.cpu_window_max = 0
        self.memory_bytes_max = 0

        self.outcomes: list[PacketOutcome] = []
        self.safe_outcomes: list[PacketOutcome] = []
        self.sent = 0
        self.lost = 0
        self.loop_packets = 0
        self.blackhole_packets = 0
        self.upstream_blackhole_packets = 0
        self.safe_sent = 0
        self.safe_lost = 0

        self.trace: list[dict[str, Any]] = []
        self.timeline_results: list[dict[str, Any]] = []
        self.origin_templates: dict[str, Route] = {}
        self.aggregation_version = 1
        self.final_signature = ""

        self._schedule_timeline()
        self._initialize_origin_routes()

    def schedule_at(self, at_ms: int, kind: str, payload: Any) -> None:
        self._sequence += 1
        heapq.heappush(self._heap, (at_ms, self._sequence, kind, payload))

    def schedule_delay(self, delay_ms: int, kind: str, payload: Any) -> None:
        self.schedule_at(self.now + max(0, delay_ms), kind, payload)

    def schedule_update(self, target: str, sender: str, route: Route,
                        delay_ms: int) -> None:
        self.pending_updates += 1
        self.pending_updates_max = max(self.pending_updates_max, self.pending_updates)
        message = Message(target=target, from_peer=sender, route=route,
                          message_id=self._sequence)
        self.schedule_delay(delay_ms, "update", message)

    def schedule_withdrawal(self, target: str, sender: str, prefix: str,
                             version: int, delay: int) -> None:
        route = Route(
            prefix=prefix,
            origin="U1",
            next_hop=sender,
            path=(sender, "U1"),
            root=sender,
            version=version,
            withdrawn=True,
            received_at=self.now,
            route_id=f"withdraw:{prefix}:v{version}",
        )
        self.schedule_update(target, sender, route, delay)

    def log(self, category: str, node: str, details: dict[str, Any] | None = None) -> None:
        self.trace.append({
            "at": self.now,
            "category": category,
            "node": node,
            "details": details or {},
        })

    def add_cpu(self, units: int = 1) -> None:
        window = self.now // self.limits.cpu_window_ms
        used = self.cpu_windows.get(window, 0) + units
        self.cpu_windows[window] = used
        self.cpu_window_max = max(self.cpu_window_max, used)

    def memory_bytes(self) -> int:
        entries = 0
        propagated = 0
        for router in self.routers.values():
            entries += sum(len(table) for table in router.adj_rib_in.values())
            entries += sum(len(table) for table in router.quarantine.values())
            entries += len(router.loc_rib)
            entries += len(router.protected_routes)
            entries += len(router.tombstones)
            propagated += len(router.propagated_withdrawals)
        return entries * 56 + propagated * 16 + self.pending_updates * 128

    def _schedule_timeline(self) -> None:
        for event in TIMELINE:
            self.schedule_at(int(event["at"]), "timeline", dict(event))

    def _initialize_origin_routes(self) -> None:
        for prefix in ALL_ORIGIN_PREFIXES:
            is_old_agg = prefix == LEGACY_AGG
            is_new_agg = prefix == NEW_AGG
            communities = ("origin:U1",)
            agg_id = None
            if is_old_agg:
                communities = ("origin:U1", "aggregation:legacy")
                agg_id = "agg-old-16"
            elif is_new_agg:
                communities = ("origin:U1", "aggregation:new")
                agg_id = "agg-new-20"
            route = Route(
                prefix=prefix,
                origin="U1",
                next_hop="U1",
                path=("U1",),
                root="U1",
                local_pref=100,
                communities=communities,
                policy_gen=None,
                version=10,
                agg_id=agg_id,
                aggregate=is_old_agg or is_new_agg,
                received_at=0,
                route_id=f"origin:{prefix}:v10",
            )
            self.origin_templates[prefix] = route
            for border in ("BR1", "BR2"):
                self.schedule_update(border, "U1", route, PEERS["U1"][border])

    def adjust_aggregation(self, now_ms: int) -> None:
        self.aggregation_version = 2
        for prefix in (NEW_AGG, *NEW_SPECS):
            route = Route(
                prefix=prefix,
                origin="U1",
                next_hop="U1",
                path=("U1",),
                root="U1",
                local_pref=100,
                communities=("origin:U1", "aggregation:new", "agg-id:10-0-0-0-20"),
                policy_gen=None,
                version=20,
                agg_id="agg-new-20",
                aggregate=prefix == NEW_AGG,
                received_at=now_ms,
                route_id=f"origin:{prefix}:v20-agg2",
            )
            self.origin_templates[prefix] = route
            for border in ("BR1", "BR2"):
                self.schedule_update(border, "U1", route, PEERS["U1"][border])
        self.log("aggregation-adjustment", "cluster", {"at": now_ms, "version": 2})

    def withdraw_legacy_plan(self, now_ms: int) -> None:
        for prefix in WITHDRAWN_PREFIXES:
            for border in ("BR1", "BR2"):
                self.schedule_withdrawal(
                    target=border,
                    sender="U1",
                    prefix=prefix,
                    version=WITHDRAW_VERSION,
                    delay=PEERS["U1"][border],
                )
        self.log("upstream-withdraw", "U1", {"at": now_ms,
                                            "prefixes": list(WITHDRAWN_PREFIXES)})

    def inject_stale(self, now_ms: int, target: str, count: int) -> None:
        if target == "RT1":
            prefixes = WITHDRAWN_PREFIXES[:count]
            peer = "BR1"
        else:
            prefixes = WITHDRAWN_PREFIXES[3:3 + count]
            peer = "BR2"
        for index, prefix in enumerate(prefixes):
            route = Route(
                prefix=prefix,
                origin="U1",
                next_hop=peer,
                path=(peer, "U1"),
                root=peer,
                local_pref=100,
                communities=("policy-gen:1", "aggregation:legacy"),
                policy_gen=1,
                version=700 + index,
                agg_id="agg-old-16",
                aggregate=prefix == LEGACY_AGG,
                stale=True,
                received_at=max(0, now_ms - 1200),
                route_id=f"stale-injection:{prefix}:{now_ms}:{index}",
            )
            self.schedule_update(target, peer, route, 0)
        self.log("stale-injection", target,
                 {"at": now_ms, "count": count, "prefixes": list(prefixes), "from": peer})

    def restart_reflector(self, target: str, up: bool, now_ms: int) -> None:
        router = self.routers[target]
        if not up:
            router.restart_down(now_ms)
            for peer_id in PEERS[target]:
                self.routers[peer_id].on_peer_session_down(target, now_ms)
            return

        router.restart_up(now_ms)
        router.sync_tombstones_from_peers(now_ms)
        router.recompute_all()
        for peer_id, delay in PEERS[target].items():
            peer = self.routers[peer_id]
            for prefix, route in list(peer.loc_rib.items()):
                if route.fallback or route.pinned or route.withdrawn:
                    continue
                advertised = route.for_advertisement(peer_id, now_ms)
                self.schedule_update(target, peer_id, advertised, delay)

    def apply_timeline(self, event: dict[str, Any]) -> None:
        at = int(event["at"])
        kind = str(event["kind"])
        target = str(event["target"])
        result: dict[str, Any] = {"at": at, "label": event["label"], "kind": kind,
                                  "target": target}
        if kind == "policy-gen2":
            self.routers[target].set_policy_generation(2, at)
            result["generation"] = 2
        elif kind == "policy-rollback-gen1":
            self.routers[target].set_policy_generation(1, at)
            result["generation"] = 1
        elif kind == "aggregation-adjustment":
            self.adjust_aggregation(at)
        elif kind == "rr-restart-down":
            self.restart_reflector(target, False, at)
        elif kind == "rr-restart-up":
            self.restart_reflector(target, True, at)
        elif kind == "upstream-withdraw":
            self.withdraw_legacy_plan(at)
        elif kind == "stale-injection":
            self.inject_stale(at, target, int(event.get("count", 1)))
        self.timeline_results.append(result)

    def process_due_events(self) -> None:
        while self._heap and self._heap[0][0] <= self.now:
            _at, _sequence, kind, payload = heapq.heappop(self._heap)
            if kind == "update":
                message: Message = payload
                window = self.now // self.limits.cpu_window_ms
                used_cpu = self.cpu_windows.get(window, 0)
                if used_cpu >= self.limits.cpu_per_window:
                    next_window_at = (window + 1) * self.limits.cpu_window_ms
                    self.schedule_at(next_window_at, "update", message)
                    continue
                self.pending_updates = max(0, self.pending_updates - 1)
                self.routers[message.target].receive(message)
            elif kind == "timeline":
                self.apply_timeline(payload)
            self.memory_bytes_max = max(self.memory_bytes_max, self.memory_bytes())

    def forward(self, source: str, destination_ip: str) -> tuple[bool, str, tuple[str, ...], str | None]:
        address = ip_int(destination_ip)
        path = [source]
        current = source
        seen = {source}
        for _hop in range(32):
            if current in ("U1", "U2"):
                return True, "delivered", tuple(path), None
            router = self.routers.get(current)
            if router is None or not router.alive:
                return False, "blackhole", tuple(path), None
            prefix = longest_match(tuple(router.loc_rib.keys()), address)
            route = router.loc_rib.get(prefix) if prefix else None
            if route is None:
                return False, "blackhole", tuple(path), prefix
            next_hop = route.next_hop
            path.append(next_hop)
            if next_hop in seen:
                return False, "loop", tuple(path), prefix
            seen.add(next_hop)
            current = next_hop
        return False, "loop", tuple(path), None

    def sample_traffic(self, now_ms: int) -> None:
        for flow in FLOWS:
            self.sent += 1
            ok, reason, path, prefix = self.forward(flow.source, flow.destination_ip)
            outcome = PacketOutcome(
                flow_id=flow.flow_id, at_ms=now_ms, source=flow.source,
                destination_ip=flow.destination_ip, prefix=prefix, ok=ok,
                reason=reason, path=path, hops=max(0, len(path) - 1),
            )
            self.outcomes.append(outcome)
            if not ok:
                self.lost += 1
                if reason == "loop":
                    self.loop_packets += 1
                elif reason == "upstream-blackhole":
                    self.upstream_blackhole_packets += 1
                else:
                    self.blackhole_packets += 1

        for flow in SAFE_FLOWS:
            self.safe_sent += 1
            ok, reason, path, prefix = self.forward(flow.source, flow.destination_ip)
            self.safe_outcomes.append(PacketOutcome(
                flow_id=flow.flow_id, at_ms=now_ms, source=flow.source,
                destination_ip=flow.destination_ip, prefix=prefix, ok=ok,
                reason=reason, path=path, hops=max(0, len(path) - 1),
            ))
            if not ok:
                self.safe_lost += 1

    def run(self) -> "Simulation":
        interval = self.limits.sample_interval_ms
        for now_ms in range(0, self.limits.horizon_ms + 1):
            self.now = now_ms
            self.process_due_events()
            if now_ms % interval == 0:
                self.sample_traffic(now_ms)
            self.memory_bytes_max = max(self.memory_bytes_max, self.memory_bytes())
        self.final_signature = self.route_signature()
        return self

    def route_signature(self) -> str:
        parts: list[tuple[Any, ...]] = []
        for router_id in sorted(self.routers):
            router = self.routers[router_id]
            for prefix in sorted(router.loc_rib):
                route = router.loc_rib[prefix]
                parts.append((
                    router_id, prefix, route.identity(), route.next_hop,
                    route.path, route.policy_gen, route.fallback, route.pinned,
                ))
        return hashlib.sha256(repr(parts).encode("utf-8")).hexdigest()

    def traffic_summary(self) -> dict[str, Any]:
        ratio = self.lost / self.sent if self.sent else 0.0
        return {
            "sent": self.sent,
            "lost": self.lost,
            "loops": self.loop_packets,
            "blackholes": self.blackhole_packets,
            "upstreamBlackholes": self.upstream_blackhole_packets,
            "lossRatio": ratio,
            "safeSent": self.safe_sent,
            "safeLost": self.safe_lost,
        }

    def resource_summary(self) -> dict[str, Any]:
        return {
            "cpuPerWindowMax": self.cpu_window_max,
            "cpuWindowCap": self.limits.cpu_per_window,
            "pendingUpdatesMax": self.pending_updates_max,
            "pendingCap": self.limits.pending_updates,
            "memoryBytesMax": self.memory_bytes_max,
            "memoryCap": self.limits.memory_bytes,
            "cpuWindows": dict(sorted(self.cpu_windows.items())),
        }
