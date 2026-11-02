"""Tests for configurable risk, PSMT metadata and extended workloads."""
import unittest

from secure_ram.controller import (Controller, RiskConfig, PageUnavailable,
                                   risk_level, risk_score)
from secure_ram.experiments import (WORKLOAD_PATTERNS, generate_workload,
                                    run_workload, security_experiments)


class ExtendedControllerTests(unittest.TestCase):
    def test_configurable_risk_factors_and_thresholds(self):
        config = RiskConfig(sensitivity_base=(0, 10, 20, 30),
                            thresholds=(20, 40, 60), probe_weight=7,
                            probe_cap=21, context_weight=9,
                            lifetime_weight=10, frequency_weight=20,
                            anomaly_weight=30)
        score = risk_score(1, probes=2, context=1, lifetime=50,
                           frequency=50, anomaly=50, config=config)
        self.assertEqual(score, 63)
        self.assertEqual(risk_level(score, config.thresholds), 3)
        self.assertEqual(risk_score(1), 38)  # stable reference default

    def test_psmt_metadata_and_key_lifecycle(self):
        c = Controller(page_size=128, rotation_interval=1)
        pid = c.allocate(sensitivity=3, data=b"secret", lifetime=20)
        first_key = c.page_metadata(pid)["key_id"]
        c.read(pid, length=6)
        c.read(pid, length=6)  # triggers rotation before serving this request
        metadata = c.page_metadata(pid)
        self.assertEqual(metadata["previous_level"], 3)
        self.assertEqual(metadata["protection_level"], 3)
        self.assertEqual(metadata["last_access_kind"], "read")
        self.assertEqual(metadata["last_actor"], 1)
        self.assertGreaterEqual(metadata["transition_count"], 1)
        self.assertNotEqual(metadata["key_id"], first_key)
        self.assertEqual(c.key_lifecycle()[first_key]["status"], "RETIRED")
        self.assertEqual(c.key_lifecycle()[metadata["key_id"]]["status"], "ACTIVE")

    def test_detailed_metrics_do_not_change_reference_summary_schema(self):
        c = Controller(page_size=128)
        pid = c.allocate(sensitivity=2, data=b"x")
        c.write(pid, b"y")
        c.read(pid, length=1)
        reference = c.summary()
        detailed = c.detailed_summary()
        self.assertNotIn("encryption_operations", reference)
        self.assertGreater(detailed["encryption_operations"], 0)
        self.assertGreater(detailed["decryption_operations"], 0)
        self.assertEqual(reference["cycles"], detailed["cycles"])

    def test_invalid_request_is_logged_as_anomaly(self):
        c = Controller(page_size=128)
        with self.assertRaises(PageUnavailable):
            c.read(999)
        self.assertEqual(c.audit_metrics["invalid_requests"], 1)
        self.assertEqual(c.events[-1]["event"], "invalid_request")

    def test_workload_generation_is_deterministic_and_complete(self):
        self.assertEqual(set(WORKLOAD_PATTERNS),
                         {"sequential", "random", "mixed", "mostly_normal",
                          "security_heavy", "attack"})
        for pattern in WORKLOAD_PATTERNS:
            with self.subTest(pattern=pattern):
                first = generate_workload(pattern, page_count=8, operations=24, seed=19)
                second = generate_workload(pattern, page_count=8, operations=24, seed=19)
                self.assertEqual(first, second)
                self.assertEqual(len(first["actions"]), 24)

    def test_extended_policy_runs_share_one_logical_trace(self):
        rows = [run_workload(mode, "attack", 7, operations=48, page_count=8)
                for mode in ("normal", "full", "adaptive")]
        for field in ("attempted_operations", "successful_operations",
                      "denied_operations", "invalid_operations"):
            self.assertEqual(len({row[field] for row in rows}), 1)
        self.assertEqual(rows[0]["confidentiality_success_rate"], 0.0)
        self.assertEqual(rows[1]["confidentiality_success_rate"], 100.0)
        self.assertEqual(rows[2]["confidentiality_success_rate"], 100.0)

    def test_security_traces_match_level_definitions(self):
        rows = security_experiments()
        self.assertEqual(len(rows), 8)
        self.assertTrue(all(row["behavior_matches_level_definition"] for row in rows))


if __name__ == "__main__":
    unittest.main()
