import unittest
from secure_ram.experiments import run_trace, attacks


class ExperimentTests(unittest.TestCase):
    def test_seed_reproduces_counters(self):
        self.assertEqual(run_trace("adaptive", "probing", 7),
                         run_trace("adaptive", "probing", 7))

    def test_identical_traces_across_policies(self):
        rows = [run_trace(m, "probing", 19) for m in ("normal", "full", "adaptive")]
        for key in ("requests", "reads", "writes", "unauthorized_detections"):
            self.assertEqual(len({r[key] for r in rows}), 1)
        self.assertEqual(rows[0]["unauthorized_detections"], 120)

    def test_all_critical_is_exact_policy_overhead(self):
        full = run_trace("full", "all_critical", 7)
        adaptive = run_trace("adaptive", "all_critical", 7)
        self.assertEqual(adaptive["cycles"] - full["cycles"], 600 * 3)

    def test_attack_demo_expected_outcomes(self):
        rows = attacks()
        self.assertEqual([r["plaintext_visible"] for r in rows[:4]], [True, False, False, False])
        self.assertEqual(rows[5]["result"], "detected_and_quarantined")
        self.assertTrue(rows[6]["old_frame_scrubbed"])
        self.assertFalse(rows[7]["physical_zeroization_proven"])


if __name__ == "__main__":
    unittest.main()
