# BGP Policy Handoff Validator Design

## 1. Problem model

The scenario combines five coupled changes:

1. Policy generation replacement (`gen1 -> gen2 -> gen1`) on local-preference and communities.
2. Aggregation plan replacement (`172.16.0.0/16` plan to `10.0.0.0/20` plus `/24` members).
3. Route Reflector `RT1` restart with session rebuild and tombstone resynchronization.
4. Upstream withdrawal of the old aggregation plan.
5. Delayed stale updates replayed after withdrawal and after policy rollback.

The required final state is stronger than “BGP eventually converges”:

- Every active destination has one deterministic best route at each router.
- The forwarding graph is acyclic and reaches an upstream origin.
- Aggregate and covered more-specific prefixes use consistent policy anchors.
- Withdrawn route identities/versions cannot return to the Loc-RIB/FIB.
- No route tagged with a different policy generation is installed or exported across reflector tiers.
- Convergence, loss, CPU, queue and memory limits are measurable.
- The unaffected prefix `203.0.113.0/24` keeps its path and delivery ratio.

## 2. Deterministic discrete-event model

`Simulation` owns a monotonic logical clock in milliseconds and a min-heap of
`(time, sequence, kind, payload)` events. The main loop advances one millisecond
at a time, drains all events due at or before the current clock, and samples
traffic every 10 ms.

Event kinds are:

- `timeline`: policy flip, aggregation adjustment, RR restart, withdrawal or stale injection.
- `update`: a BGP-like route advertisement or withdrawal delivered to one router.

Link delays come from `topology.LINKS` and are fixed. There is no wall-clock
timing, random network loss or nondeterministic map iteration in the control
plane. The `seed` is retained for a deterministic RNG and campaign identity; the
default incident script is reproducible across seeds.

Traffic consists of eight critical flows and four unaffected flows. Each flow
samples at `0, 10, ..., 7210 ms`, giving 722 samples per flow and
`8 * 722 = 5776` critical packets.

## 3. Route and policy generation

A `Route` contains:

- prefix and origin;
- direct next hop and path vector in sender-to-origin order;
- `root`, the border/upstream region reached by the route;
- local preference and communities;
- `policy_gen` (`1`, `2`, or `None` for upstream/protected routes);
- monotonic `version`;
- aggregation metadata and flags (`aggregate`, `fallback`, `pinned`, `withdrawn`, `stale`).

Each router has one atomic current `policy_gen`. A route received from a peer is
admitted to `Adj-RIB-In` only when:

1. the router is alive and the peer session exists;
2. the path does not already contain the local router (path-vector loop check);
3. for the safe plane, no tombstone has a version greater than or equal to the
   route version;
4. for the safe plane, the route generation matches the local generation.

A generation mismatch is stored in `quarantine[peer][prefix]` and counted. It is
never selected or exported. When the router changes generation, matching
quarantined routes are moved into Adj-RIB-In; all remaining old-generation
entries are discarded. This models an atomic policy handoff with generation
fencing rather than allowing each router to mix attributes from two policy
epochs.

After best-path selection, the selected route is localized with the router's
current policy attributes. Therefore a normal Loc-RIB route always carries the
local generation, and every advertisement's generation equals the sender's
current generation. `exportGenMismatches` is a hard invariant counter.

## 4. Withdrawal fence and restart recovery

A withdrawal creates a `Tombstone(prefix, version, at, reason, route_id)` at each
router that processes it. Tombstones retain the highest version seen.

The fence is enforced in two places:

- On ingress: a normal update with `route.version <= tombstone.version` is rejected.
- During recomputation: stale Adj-RIB entries that survived a partial withdrawal
  flood are evicted before selection.

Withdrawal propagation is idempotent per `(prefix, version)` and skips the
incoming peer. In a cyclic graph this can leave some per-peer Adj entries stale
until duplicate withdrawals arrive; the recomputation fence prevents those
entries from affecting forwarding.

When `RT1` restarts:

1. its session tables and Loc-RIB are cleared while tombstones and policy state
   are retained;
2. its neighbors remove routes learned via RT1 and recompute;
3. on recovery RT1 merges tombstone high-water marks from all neighbors;
4. RT1 reinstalls local protected routes while Adj tables are empty;
5. each neighbor sends its current non-protected Loc routes to RT1.

The stale injections at 4400 ms and 6600 ms carry old versions (`700..702`)
below the withdrawal fence version `900`; all five are rejected.

## 5. Aggregation consistency

The new aggregate `10.0.0.0/20` covers `10.0.1.0/24` through `10.0.4.0/24`.
The old aggregate `172.16.0.0/16` covers the old `172.16.1.0/24` through
`172.16.4.0/24` plan.

The safe selector uses an aggregate-aware anchor:

- gen1 prefers `root == BR1`;
- gen2 prefers `root == BR2`.

The anchor key has priority over local preference and path length. Thus an
aggregate and its covered specifics, when selected by the same router under the
same policy generation, choose the same root border. The final verifier sweeps
every active prefix at every router and reports any forwarding failure.

This is a simplified but executable model of a production aggregation
consistency rule: aggregate and member routes should carry aligned policy
communities/local-preference, and a controller or route-selection guard should
reject or pin an aggregate whose members use incompatible egress regions.

## 6. Loop and blackhole prevention

Control-plane loop prevention has two layers:

- Path-vector check rejects an advertisement whose path already contains the
  receiving router.
- Split horizon skips advertising a best route back to the direct next-hop peer
  from which that best route was learned.

Data-plane verification calls `Simulation.forward(source, destination_ip)` for
every sampled packet and final sweep destination. It performs longest-prefix
match in the current Loc-RIB, follows `Route.next_hop`, records the path, and
stops on:

- arrival at `U1`/`U2` (delivered);
- missing RIB/prefix (blackhole);
- repeated node (loop);
- non-alive router or TTL exhaustion (loop/blackhole).

Protected fallback routes provide a generation-neutral path when no eligible
current-generation candidate exists. The unaffected prefix has a pinned path
through `RT2/BR2`, so the RT1 restart cannot change its observed edge paths.

## 7. Resource bounds

The default limits are exactly the task values:

```text
convergenceMs = 8000
lossRatio = 0.001
cpuPerWindow = 150 units per 100 ms
pendingUpdates = 300
memoryBytes = 65536
```

CPU usage is charged per processed update and grouped by logical 100 ms window.
If a window reaches the cap, the event loop reschedules remaining update messages
to the next window; this is the simulator's backpressure/budget mechanism.

`pending_updates` counts scheduled update messages not yet processed. Memory is
estimated from logical table entries (`Adj-RIB-In`, quarantine, Loc-RIB,
protected routes, tombstones), propagated withdrawal records and queued
messages. It is a deterministic control-plane state estimate, not Python
process RSS.

The verifier fails `INV-8` if any high-water mark exceeds its cap.

## 8. Invariants

| ID | Invariant | Evidence |
| --- | --- | --- |
| INV-1 | Deterministic single best path and aggregation consistency | Replayed final RIB signature equal; no order-dependent candidate; aggregate/member root, next hop and path match for all 40 router-member comparisons |
| INV-2 | Loop-free forwarding | Final router/prefix sweep plus sampled loop packets |
| INV-3 | No blackhole | Final sweep plus sampled blackhole/upstream-blackhole counters |
| INV-4 | Withdrawn routes do not return | Resurrected Loc entries and rejected stale count |
| INV-5 | No generation mixing | Mixed installs/export mismatches/final mixed entries/nonempty quarantine |
| INV-6 | Convergence deadline | Last RIB change relative to first disruption and critical RR failure |
| INV-7 | Loss SLO | `lost / sent < 0.001` |
| INV-8 | Resource caps | CPU window, pending queue and memory high-water checks |
| INV-9 | Unaffected stability | Safe flow path sets and safe packet loss |

The safe scenario passes all nine. The unsafe plane is deliberately run with
the same timeline and fails INV-2, INV-3, INV-4, INV-7 and INV-9, proving the
checks detect the described pathology.

## 9. What the simulator does not model

It does not implement wire-encoded BGP, TCP sessions, real route-reflector
clustering, IGP metrics, BGP best-path tie-breakers in full, hardware FIB
programming latency, or production congestion/throughput. Link delays are fixed
logical values and traffic is a deterministic probe oracle.

For production validation, replace the in-process message bus with real BGP
sessions or a routing-control emulator, replace `memory_bytes()` with device/agent
resource telemetry, and run the same timeline as a chaos campaign. The state
machine and invariant list remain the acceptance contract.
