"""Deterministic BGP policy/aggregation handoff validator.

The package is an in-process control-plane and forwarding oracle.  It does not
open sockets or configure real routers; the state machine and invariants are
intended to be a executable reference for a safe BGP handoff design.
"""

from .model import Limits, Route, Tombstone
from .scenario import run_acceptance, run_scenario, run_simulation

__version__ = "1.0.0"

__all__ = [
    "Limits",
    "Route",
    "Tombstone",
    "run_scenario",
    "run_simulation",
    "run_acceptance",
    "__version__",
]
