"""Immutable-ish route records and fixed resource limits."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Any


@dataclass(frozen=True)
class Limits:
    convergence_ms: int = 8000
    loss_ratio: float = 0.001
    cpu_per_window: int = 150
    cpu_window_ms: int = 100
    pending_updates: int = 300
    memory_bytes: int = 65536
    horizon_ms: int = 7210
    sample_interval_ms: int = 10


@dataclass
class Route:
    prefix: str
    origin: str
    next_hop: str
    path: tuple[str, ...]
    root: str
    local_pref: int = 100
    communities: tuple[str, ...] = ()
    policy_gen: int | None = 1
    version: int = 1
    agg_id: str | None = None
    aggregate: bool = False
    fallback: bool = False
    pinned: bool = False
    withdrawn: bool = False
    stale: bool = False
    received_at: int = 0
    route_id: str = ""

    def identity(self) -> str:
        return self.route_id or f"{self.prefix}:{self.version}:{self.next_hop}"

    def wire_bytes(self) -> int:
        return (
            len(self.prefix)
            + len(self.origin)
            + len(self.next_hop)
            + len(self.root)
            + len(self.route_id)
            + sum(len(node) for node in self.path)
            + sum(len(value) for value in self.communities)
            + 48
        )

    def with_policy(self, generation: int, local_pref: int, communities: tuple[str, ...],
                    now_ms: int, route_id: str | None = None) -> "Route":
        return replace(
            self,
            policy_gen=generation,
            local_pref=local_pref,
            communities=tuple(communities),
            received_at=now_ms,
            route_id=route_id or f"{self.prefix}#gen{generation}#v{self.version}#{self.root}",
        )

    def for_advertisement(self, sender: str, now_ms: int) -> "Route":
        return replace(
            self,
            next_hop=sender,
            path=(sender, *self.path),
            received_at=now_ms,
        )


@dataclass(frozen=True)
class Tombstone:
    prefix: str
    version: int
    at: int
    reason: str
    route_id: str


@dataclass(frozen=True)
class Flow:
    flow_id: str
    source: str
    destination_ip: str
    kind: str


@dataclass
class PacketOutcome:
    flow_id: str
    at_ms: int
    source: str
    destination_ip: str
    prefix: str | None
    ok: bool
    reason: str = "delivered"
    path: tuple[str, ...] = ()
    hops: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "flowId": self.flow_id,
            "at": self.at_ms,
            "source": self.source,
            "destination": self.destination_ip,
            "prefix": self.prefix,
            "ok": self.ok,
            "reason": self.reason,
            "path": list(self.path),
            "hops": self.hops,
        }


@dataclass
class CheckResult:
    check_id: str
    name: str
    passed: bool
    details: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {"id": self.check_id, "name": self.name, "pass": self.passed,
                "details": self.details}
