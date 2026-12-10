from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from bgp_handoff_validator.model import Limits
from bgp_handoff_validator.prefix import contains, longest_match, ip_int
from bgp_handoff_validator.scenario import run_acceptance, run_scenario
from bgp_handoff_validator.simulator import Simulation

ROOT = Path(__file__).resolve().parents[1]


class PrefixHelperTests(unittest.TestCase):
    def test_aggregation_hierarchy(self) -> None:
        self.assertTrue(contains("10.0.0.0/20", "10.0.1.0/24"))
        self.assertTrue(contains("172.16.0.0/16", "172.16.4.0/24"))
        self.assertFalse(contains("10.0.0.0/20", "10.1.0.0/24"))
        self.assertFalse(contains("172.16.0.0/16", "172.17.0.0/24"))

    def test_longest_match_prefers_specific(self) -> None:
        prefixes = ("10.0.0.0/16", "10.0.0.0/20", "10.0.1.0/24")
        self.assertEqual(longest_match(prefixes, ip_int("10.0.1.10")), "10.0.1.0/24")
        self.assertEqual(longest_match(prefixes, ip_int("10.0.0.10")), "10.0.0.0/20")


class SafeScenarioTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.report = run_scenario(seed=7, mitigation=True, replay=False)
        cls.checks = {check["id"]: check for check in cls.report["checks"]}

    def test_all_invariants_pass(self) -> None:
        self.assertTrue(self.report["pass"], msg=json.dumps(self.report, ensure_ascii=False))
        self.assertEqual(len(self.report["checks"]), 9)
        for check in self.report["checks"]:
            self.assertTrue(check["pass"], msg=f"{check['id']}: {check['details']}")

    def test_aggregate_and_specific_paths_match(self) -> None:
        consistency = self.checks["INV-1"]["details"]["aggregationConsistency"]
        self.assertEqual(consistency["comparisons"], 40)
        self.assertEqual(consistency["mismatches"], [])

    def test_traffic_count_and_zero_loss(self) -> None:
        traffic = self.report["traffic"]
        self.assertEqual(traffic["sent"], 5776)
        self.assertEqual(traffic["lost"], 0)
        self.assertEqual(traffic["loops"], 0)
        self.assertEqual(traffic["blackholes"], 0)
        self.assertLess(traffic["lossRatio"], self.report["limits"]["lossRatio"])
        self.assertEqual(self.report["unaffectedTraffic"]["sent"], 2888)
        self.assertEqual(self.report["unaffectedTraffic"]["lost"], 0)

    def test_withdrawal_and_generation_fences(self) -> None:
        mechanisms = self.report["mechanisms"]
        self.assertEqual(mechanisms["rejectedStale"], 5)
        self.assertEqual(mechanisms["genMixedInstalls"], 0)
        self.assertEqual(mechanisms["exportGenMismatches"], 0)
        self.assertGreater(mechanisms["quarantined"], 0)
        self.assertEqual(self.checks["INV-4"]["details"]["resurrected"], [])
        self.assertEqual(self.checks["INV-5"]["details"]["finalMixed"], [])

    def test_convergence_deadline_and_timeline(self) -> None:
        details = self.checks["INV-6"]["details"]
        self.assertEqual(self.report["converged"]["lastRibChangeAt"], 6300)
        self.assertEqual(details["convergenceAfterFirstDisruptionMs"], 5300)
        self.assertEqual(details["afterFirstFailureMs"], 3300)
        self.assertLessEqual(details["convergenceAfterFirstDisruptionMs"], 8000)
        self.assertEqual(len(self.report["converged"]["disruptions"]), 26)

    def test_resource_caps_are_respected(self) -> None:
        resources = self.report["resources"]
        limits = self.report["limits"]
        self.assertLessEqual(resources["cpuPerWindowMax"], limits["cpuPerWindow"])
        self.assertLessEqual(resources["pendingUpdatesMax"], limits["pendingUpdates"])
        self.assertLessEqual(resources["memoryBytesMax"], limits["memoryBytes"])

    def test_replay_is_deterministic(self) -> None:
        replay_report = run_scenario(seed=7, mitigation=True, replay=True)
        self.assertTrue(replay_report["pass"])
        self.assertTrue(replay_report["checks"][0]["details"]["replayStable"])
        self.assertEqual(
            replay_report["checks"][0]["details"]["finalSignature"],
            run_scenario(seed=7, mitigation=True, replay=False)["checks"][0]["details"]["finalSignature"],
        )

    def test_multiple_seeds_pass(self) -> None:
        for seed in (1, 11, 23, 76338):
            report = run_scenario(seed=seed, mitigation=True, replay=False)
            self.assertTrue(report["pass"], msg=f"seed {seed} failed")
            self.assertEqual(report["traffic"]["sent"], 5776)
            self.assertEqual(report["traffic"]["lost"], 0)


class NegativeBaselineTests(unittest.TestCase):
    def test_naive_plane_reproduces_incident(self) -> None:
        report = run_scenario(seed=7, mitigation=False, replay=False)
        self.assertFalse(report["pass"])
        checks = {check["id"]: check for check in report["checks"]}
        for check_id in ("INV-2", "INV-3", "INV-4", "INV-7", "INV-9"):
            self.assertFalse(checks[check_id]["pass"], msg=check_id)
        self.assertGreater(report["traffic"]["loops"], 0)
        self.assertGreater(report["traffic"]["blackholes"], 0)
        self.assertGreater(report["traffic"]["lossRatio"], 0.001)
        self.assertTrue(checks["INV-4"]["details"]["resurrected"])
        self.assertTrue(checks["INV-2"]["details"]["finalSweepLoops"])
        self.assertTrue(checks["INV-9"]["details"]["unstableFlows"])

    def test_acceptance_campaign_requires_negative_detection(self) -> None:
        acceptance = run_acceptance(seeds=(7,))
        self.assertTrue(acceptance["pass"])
        self.assertTrue(acceptance["gates"]["allSafeSeedsPass"])
        self.assertTrue(acceptance["gates"]["legacyPathologiesDetected"])


class DirectProtocolTests(unittest.TestCase):
    def test_cpu_budget_defers_without_exceeding_window(self) -> None:
        limits = Limits(cpu_per_window=10, cpu_window_ms=100, horizon_ms=1200)
        sim = Simulation(seed=1, mitigation=True, limits=limits).run()
        self.assertLessEqual(sim.cpu_window_max, 10)
        self.assertLessEqual(sim.pending_updates_max, limits.pending_updates)
        self.assertLessEqual(sim.memory_bytes_max, limits.memory_bytes)


class CliTests(unittest.TestCase):
    def test_cli_run_writes_passing_json(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "report.json"
            result = subprocess.run(
                [sys.executable, str(ROOT / "validate.py"), "run",
                 "--seed", "7", "--no-replay", "--out", str(output)],
                cwd=ROOT, text=True, capture_output=True, timeout=60,
            )
            self.assertEqual(result.returncode, 0, msg=result.stderr + result.stdout)
            report = json.loads(output.read_text(encoding="utf-8"))
            self.assertTrue(report["pass"])

    def test_cli_acceptance_writes_summary(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            report_path = Path(directory) / "acceptance.json"
            result_path = Path(directory) / "result.json"
            result = subprocess.run(
                [sys.executable, str(ROOT / "validate.py"), "acceptance",
                 "--seeds", "7", "--out", str(report_path),
                 "--result-out", str(result_path)],
                cwd=ROOT, text=True, capture_output=True, timeout=120,
            )
            self.assertEqual(result.returncode, 0, msg=result.stderr + result.stdout)
            acceptance = json.loads(report_path.read_text(encoding="utf-8"))
            summary = json.loads(result_path.read_text(encoding="utf-8"))
            self.assertTrue(acceptance["pass"])
            self.assertTrue(summary["pass"])


if __name__ == "__main__":
    unittest.main()
