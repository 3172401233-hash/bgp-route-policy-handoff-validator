"""Small IPv4 prefix helpers used by the deterministic simulator."""

from __future__ import annotations

import ipaddress
from functools import lru_cache
from typing import Iterable


@lru_cache(maxsize=2048)
def network(prefix: str) -> ipaddress.IPv4Network:
    return ipaddress.ip_network(prefix, strict=False)


def prefix_int(prefix: str) -> tuple[int, int, int]:
    net = network(prefix)
    return int(net.network_address), net.prefixlen, int(net.netmask)


def ip_int(ip: str) -> int:
    return int(ipaddress.IPv4Address(ip))


def contains(parent: str, child: str) -> bool:
    return network(child).subnet_of(network(parent))


def matches(prefix: str, address: int) -> bool:
    network_address, _, mask = prefix_int(prefix)
    return (address & mask) == network_address


def longest_match(prefixes: Iterable[str], address: int) -> str | None:
    best: str | None = None
    best_length = -1
    for prefix in prefixes:
        _, prefix_length, _ = prefix_int(prefix)
        if prefix_length > best_length and matches(prefix, address):
            best = prefix
            best_length = prefix_length
    return best
