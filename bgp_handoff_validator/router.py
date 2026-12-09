"""Per-router BGP state machine and deterministic policy selection."""

from __future__ import annotations

from dataclasses import replace
from typing import TYPE_CHECKING, Any

from .model import Route, Tombstone
from .prefix import longest_match
from .topology import (
    CRITICAL_PREFIXES,
    FALLBACK_PATHS,
    PEERS,
    POLICY_ATTRIBUTES,
    SAFE_PIN_NEXT_HOP,
    SAFE_PIN_PATH,
    SAFE_PREFIX,
)

if TYPE_CHECKING:
    from .simulator import Message, Simulation


def path_delay(path: tuple[str, ...]) -> int:
    total = 0
    for left, right in zip(path, path[1:]):
        total += PEERS.get(left, {}).get(right, 0)
    return total


def select_best(candidates: list[Route], router: "Router", safe: bool) -> Route:
    if safe:
        desired_anchor = str(POLICY_ATTRIBUTES[router.policy_gen]["anchor"])

        def safe_key(route: Route) -> tuple[Any, ...]:
            return (
                0 if route.root == desired_anchor else 1,
                -int(route.local_pref),
                len(route.path),
                path_delay(route.path),
                route.root,
                route.next_hop,
                route.route_id,
            )

        return min(candidates, key=safe_key)

    def naive_key(route: Route) -> tuple[Any, ...]:
        return (
            -int(route.local_pref),
            len(route.path),
            route.received_at,
            path_delay(route.path),
            route.root,
            route.next_hop,
            route.route_id,
        )

    return min(candidates, key=naive_key)


class Router:
    def __init__(self, simulation: "Simulation", node_id: str) -> None:
        self.sim = simulation
        self.node_id = node_id
        self.alive = True
        self.boot_id = 1
        self.policy_gen = 1

        self.adj_rib_in: dict[str, dict[str, Route]] = {
            peer: {} for peer in PEERS[node_id]
        }
        self.quarantine: dict[str, dict[str, Route]] = {
            peer: {} for peer in PEERS[node_id]
        }
        self.loc_rib: dict[str, Route] = {}
        self.protected_routes: dict[str, Route] = {}
        self.tombstones: dict[str, Tombstone] = {}
        self.propagated_withdrawals: set[tuple[str, int]] = set()
        self.quarantine_admissions = 0

        self._build_protected_routes()
        # Bootstrap the forwarding plane with protected routes.  These are not
        # counted as incident-time fallback activations until a recompute has
        # to reinstall one after a restart or a policy/route gap.
        for prefix, route in self.protected_routes.items():
            self.loc_rib[prefix] = route

    @property
    def id(self) -> str:
        return self.node_id

    def _build_protected_routes(self) -> None:
        if self.node_id == "U1":
            return
        for prefix in CRITICAL_PREFIXES:
            if prefix == SAFE_PREFIX:
                next_hop = SAFE_PIN_NEXT_HOP[self.node_id]
                path = SAFE_PIN_PATH[self.node_id]
                route = Route(
                    prefix=prefix,
                    origin="U1",
                    next_hop=next_hop,
                    path=path,
                    root="BR2",
                    local_pref=500,
                    communities=("unaffected:stable-pin",),
                    policy_gen=None,
                    version=0,
                    route_id=f"pinned:{prefix}:{self.node_id}",
                    pinned=True,
                )
            else:
                next_hop, path = FALLBACK_PATHS[self.node_id]
                route = Route(
                    prefix=prefix,
                    origin="protected-backbone",
                    next_hop=next_hop,
                    path=path,
                    root="BR1",
                    local_pref=0,
                    communities=("protected:fallback",),
                    policy_gen=None,
                    version=0,
                    route_id=f"fallback:{prefix}:{self.node_id}",
                    fallback=True,
                )
            self.protected_routes[prefix] = route

    def known_prefixes(self) -> set[str]:
        prefixes = set(self.protected_routes)
        prefixes.update(self.loc_rib)
        for table in self.adj_rib_in.values():
            prefixes.update(table)
        for table in self.quarantine.values():
            prefixes.update(table)
        return prefixes

    def add_tombstone(self, route: Route, reason: str) -> bool:
        current = self.tombstones.get(route.prefix)
        if current is not None and route.version <= current.version:
            return False
        self.tombstones[route.prefix] = Tombstone(
            prefix=route.prefix,
            version=route.version,
            at=self.sim.now,
            reason=reason,
            route_id=route.identity(),
        )
        return True

    def sync_tombstones_from_peers(self, now_ms: int) -> int:
        merged = 0
        for peer_id in PEERS[self.node_id]:
            peer = self.sim.routers.get(peer_id)
            if peer is None:
                continue
            for prefix, tombstone in peer.tombstones.items():
                current = self.tombstones.get(prefix)
                if current is None or tombstone.version > current.version:
                    self.tombstones[prefix] = tombstone
                    merged += 1
        self.sim.log("tombstone-sync", self.node_id, {"at": now_ms, "merged": merged})
        return merged

    def receive(self, message: "Message") -> None:
        if not self.alive:
            return
        route = message.route
        peer = message.from_peer
        if peer not in PEERS[self.node_id]:
            return
        self.sim.add_cpu(1)

        if peer == "U1" and not route.withdrawn:
            route = replace(route, root=self.node_id, next_hop="U1")

        if not route.withdrawn and self.node_id in route.path:
            self.sim.log(
                "path-loop-rejected",
                self.node_id,
                {"prefix": route.prefix, "from": peer, "path": list(route.path)},
            )
            return

        if route.withdrawn:
            self._handle_withdrawal(route, peer)
            return

        tombstone = self.tombstones.get(route.prefix)
        if self.sim.safe and tombstone is not None and route.version <= tombstone.version:
            if route.stale:
                self.sim.mechanisms["rejectedStale"] += 1
            self.sim.log(
                "stale-rejected",
                self.node_id,
                {
                    "prefix": route.prefix,
                    "from": peer,
                    "version": route.version,
                    "tombstoneVersion": tombstone.version,
                    "stale": route.stale,
                },
            )
            return

        if (
            self.sim.safe
            and route.policy_gen is not None
            and route.policy_gen != self.policy_gen
        ):
            self.quarantine.setdefault(peer, {})[route.prefix] = route
            self.sim.mechanisms["quarantined"] += 1
            self.sim.log(
                "update-quarantined",
                self.node_id,
                {
                    "prefix": route.prefix,
                    "from": peer,
                    "routeGen": route.policy_gen,
                    "routerGen": self.policy_gen,
                    "version": route.version,
                },
            )
            return

        self.adj_rib_in.setdefault(peer, {})[route.prefix] = route
        if self.recompute(route.prefix):
            self.propagate(route.prefix)

    def _handle_withdrawal(self, route: Route, peer: str) -> None:
        self.adj_rib_in.get(peer, {}).pop(route.prefix, None)
        self.quarantine.get(peer, {}).pop(route.prefix, None)
        self.add_tombstone(route, "upstream-withdrawal")
        changed = self.recompute(route.prefix)
        self.sim.log(
            "withdrawal-received",
            self.node_id,
            {"prefix": route.prefix, "from": peer, "version": route.version,
             "changed": changed},
        )
        key = (route.prefix, route.version)
        if key in self.propagated_withdrawals:
            return
        self.propagated_withdrawals.add(key)
        for other_peer, delay in PEERS[self.node_id].items():
            if other_peer == peer:
                continue
            self.sim.schedule_withdrawal(
                target=other_peer,
                sender=self.node_id,
                prefix=route.prefix,
                version=route.version,
                delay=delay,
            )

    def set_policy_generation(self, generation: int, now_ms: int) -> None:
        previous = self.policy_gen
        self.policy_gen = generation
        admitted = 0
        for peer_id, quarantined in list(self.quarantine.items()):
            for prefix, route in list(quarantined.items()):
                if route.policy_gen == generation:
                    self.adj_rib_in.setdefault(peer_id, {})[prefix] = route
                    admitted += 1
            quarantined.clear()
        self.quarantine_admissions += admitted
        self.sim.log(
            "policy-generation-applied",
            self.node_id,
            {"at": now_ms, "from": previous, "to": generation, "admitted": admitted},
        )
        changed_prefixes = []
        for prefix in sorted(self.known_prefixes()):
            if self.recompute(prefix):
                changed_prefixes.append(prefix)
        for prefix in changed_prefixes:
            self.propagate(prefix)

    def on_peer_session_down(self, peer_id: str, now_ms: int) -> None:
        self.adj_rib_in.pop(peer_id, None)
        self.quarantine.pop(peer_id, None)
        self.sim.log("session-down", self.node_id, {"peer": peer_id, "at": now_ms})
        changed = [prefix for prefix in sorted(self.known_prefixes()) if self.recompute(prefix)]
        for prefix in changed:
            self.propagate(prefix)

    def restart_down(self, now_ms: int) -> None:
        self.alive = False
        self.boot_id += 1
        self.adj_rib_in = {peer: {} for peer in PEERS[self.node_id]}
        self.quarantine = {peer: {} for peer in PEERS[self.node_id]}
        self.loc_rib.clear()
        self.sim.log("router-restart-down", self.node_id, {"at": now_ms, "boot": self.boot_id})

    def restart_up(self, now_ms: int) -> None:
        self.alive = True
        self.boot_id += 1
        self.adj_rib_in = {peer: {} for peer in PEERS[self.node_id]}
        self.quarantine = {peer: {} for peer in PEERS[self.node_id]}
        self.loc_rib.clear()
        self.sim.log("router-restart-up", self.node_id, {"at": now_ms, "boot": self.boot_id})

    def recompute_all(self) -> list[str]:
        changed = [prefix for prefix in sorted(self.known_prefixes()) if self.recompute(prefix)]
        for prefix in changed:
            self.propagate(prefix)
        return changed

    def recompute(self, prefix: str) -> bool:
        old_route = self.loc_rib.get(prefix)
        candidates: list[Route] = []
        tombstone = self.tombstones.get(prefix)
        for peer_id, peer_routes in self.adj_rib_in.items():
            route = peer_routes.get(prefix)
            if route is None or route.fallback or route.pinned:
                continue
            if self.sim.safe and tombstone is not None and route.version <= tombstone.version:
                peer_routes.pop(prefix, None)
                self.sim.log(
                    "tombstone-evicted-adj",
                    self.node_id,
                    {"prefix": prefix, "from": peer_id, "version": route.version,
                     "tombstoneVersion": tombstone.version},
                )
                continue
            if (
                self.sim.safe
                and route.policy_gen is not None
                and route.policy_gen != self.policy_gen
            ):
                continue
            candidates.append(route)

        protected = self.protected_routes.get(prefix)
        new_route: Route | None
        if self.sim.safe and prefix == SAFE_PREFIX and protected is not None:
            new_route = protected
        elif candidates:
            best = select_best(candidates, self, self.sim.safe)
            attributes = POLICY_ATTRIBUTES[self.policy_gen]
            new_route = best.with_policy(
                generation=self.policy_gen,
                local_pref=int(attributes["local_pref"]),
                communities=tuple(attributes["communities"]),
                now_ms=self.sim.now,
            )
            if self.sim.safe and best.policy_gen is not None and best.policy_gen != self.policy_gen:
                self.sim.mechanisms["genMixedInstalls"] += 1
        elif protected is not None:
            new_route = protected
        else:
            new_route = None

        old_id = old_route.identity() if old_route is not None else None
        new_id = new_route.identity() if new_route is not None else None
        if old_id == new_id and old_route is not None:
            self.loc_rib[prefix] = old_route
            return False

        if new_route is None:
            self.loc_rib.pop(prefix, None)
        else:
            self.loc_rib[prefix] = new_route
            if new_route.fallback and not new_route.pinned:
                self.sim.mechanisms["fallbackInstalls"] += 1

        self.sim.mechanisms["bestChanges"] += 1
        self.sim.rib_changes += 1
        self.sim.last_rib_change_at = self.sim.now
        self.sim.log(
            "best-change",
            self.node_id,
            {
                "prefix": prefix,
                "old": old_id,
                "new": new_id,
                "fallback": bool(new_route and new_route.fallback),
                "pinned": bool(new_route and new_route.pinned),
            },
        )
        return True

    def propagate(self, prefix: str) -> None:
        route = self.loc_rib.get(prefix)
        if route is None or route.fallback or route.pinned:
            return
        for peer_id, delay in PEERS[self.node_id].items():
            if peer_id == route.next_hop:
                continue
            advertised = route.for_advertisement(self.node_id, self.sim.now)
            if advertised.policy_gen != self.policy_gen:
                self.sim.mechanisms["exportGenMismatches"] += 1
            self.sim.schedule_update(
                target=peer_id,
                sender=self.node_id,
                route=advertised,
                delay_ms=delay,
            )

    def forward_next(self, address: int) -> tuple[str | None, Route | None, str | None]:
        prefix = longest_match(tuple(self.loc_rib.keys()), address)
        if prefix is None:
            return None, None, None
        route = self.loc_rib.get(prefix)
        if route is None:
            return prefix, None, None
        return prefix, route, route.next_hop
