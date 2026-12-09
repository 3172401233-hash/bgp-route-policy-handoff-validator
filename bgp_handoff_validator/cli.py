"""Command-line entry point for the BGP handoff validator."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence

from .scenario import run_acceptance, run_scenario


def _write_json(path: str | Path, payload: dict[str, Any]) -> None:
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
                      encoding="utf-8")


def _print_run_summary(report: dict[str, Any]) -> None:
    traffic = report["traffic"]
    resources = report["resources"]
    print("BGP route policy handoff validator")
    print(f"  scenario: {report['scenario']}")
    print(f"  seed: {report['seed']}  mitigation: {report['mitigation']}")
    print(f"  last RIB change: {report['converged']['lastRibChangeAt']} ms; "
          f"RIB changes: {report['converged']['ribChanges']}")
    print(f"  traffic: sent={traffic['sent']} lost={traffic['lost']} "
          f"loops={traffic['loops']} blackholes={traffic['blackholes']} "
          f"lossRatio={traffic['lossRatio']:.6f}")
    print(f"  mechanisms: {json.dumps(report['mechanisms'], ensure_ascii=False, sort_keys=True)}")
    print(f"  resources: cpuMax={resources['cpuPerWindowMax']}/"
          f"{report['limits']['cpuPerWindow']} pendingMax={resources['pendingUpdatesMax']}/"
          f"{report['limits']['pendingUpdates']} memoryMax={resources['memoryBytesMax']}/"
          f"{report['limits']['memoryBytes']}")
    for check in report["checks"]:
        marker = "PASS" if check["pass"] else "FAIL"
        print(f"  [{marker}] {check['id']} {check['name']}")
    print(f"  overall: {'PASS' if report['pass'] else 'FAIL'}")


def _parse_seeds(value: str) -> tuple[int, ...]:
    return tuple(int(item.strip()) for item in value.split(",") if item.strip())


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bgp-handoff-validator",
        description="Deterministic BGP policy/aggregation handoff and invariant validator.",
    )
    subparsers = parser.add_subparsers(dest="command")

    run_parser = subparsers.add_parser("run", help="Run one deterministic scenario")
    run_parser.add_argument("--seed", type=int, default=7)
    run_parser.add_argument("--no-mitigation", action="store_true",
                            help="Run the deliberately unsafe legacy control plane")
    run_parser.add_argument("--out", default="artifacts/bgp-route-handoff-report.json")
    run_parser.add_argument("--no-replay", action="store_true",
                            help="Skip the second deterministic replay comparison")
    run_parser.add_argument("--fail-on-failure", action="store_true",
                            help="Return exit code 1 when invariants fail")

    acceptance_parser = subparsers.add_parser(
        "acceptance", help="Run safe seed campaign plus negative baseline")
    acceptance_parser.add_argument("--seeds", default="7,11,23,76338")
    acceptance_parser.add_argument(
        "--out", default="artifacts/bgp-route-handoff-acceptance.json")
    acceptance_parser.add_argument("--result-out", default="artifacts/result.json")
    acceptance_parser.add_argument("--fail-on-failure", action="store_true")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        args.command = "run"
        args.seed = 7
        args.no_mitigation = False
        args.out = "artifacts/bgp-route-handoff-report.json"
        args.no_replay = False
        args.fail_on_failure = False

    if args.command == "run":
        report = run_scenario(
            seed=args.seed,
            mitigation=not args.no_mitigation,
            replay=not args.no_replay,
        )
        _print_run_summary(report)
        if args.out:
            _write_json(args.out, report)
            print(f"  report: {args.out}")
        if not report["pass"]:
            return 1
        return 0

    acceptance = run_acceptance(seeds=_parse_seeds(args.seeds))
    _write_json(args.out, acceptance)
    result = {
        "uid": "76338",
        "tool": "bgp-route-policy-handoff-validator",
        "pass": acceptance["pass"],
        "gates": acceptance["gates"],
        "seeds": acceptance["seeds"],
        "safeReports": [
            {
                "seed": report["seed"],
                "pass": report["pass"],
                "lastRibChangeAt": report["converged"]["lastRibChangeAt"],
                "ribChanges": report["converged"]["ribChanges"],
                "traffic": report["traffic"],
                "mechanisms": report["mechanisms"],
                "resources": report["resources"],
            }
            for report in acceptance["safeReports"]
        ],
        "legacyEvidence": acceptance["legacyBaseline"]["evidence"],
        "report": args.out,
    }
    _write_json(args.result_out, result)
    print("BGP route policy handoff acceptance")
    print(f"  safe seeds: {', '.join(map(str, acceptance['seeds']))}")
    for report in acceptance["safeReports"]:
        print(f"  seed {report['seed']}: {'PASS' if report['pass'] else 'FAIL'} "
              f"lastRib={report['converged']['lastRibChangeAt']} "
              f"loss={report['traffic']['lost']}/{report['traffic']['sent']}")
    legacy = acceptance["legacyBaseline"]["evidence"]
    print(f"  legacy baseline detected: {acceptance['gates']['legacyPathologiesDetected']} "
          f"failed={legacy['failedChecks']} loops={legacy['loops']} "
          f"holes={legacy['blackholes']} resurrected={len(legacy['resurrected'])}")
    print(f"  overall: {'PASS' if acceptance['pass'] else 'FAIL'}")
    print(f"  acceptance report: {args.out}")
    print(f"  result summary: {args.result_out}")
    if not acceptance["pass"]:
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
