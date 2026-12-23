import unittest
from helpers import fresh_config_dir
from security_learning import assess


class SecurityLearningTests(unittest.TestCase):
    def test_minimum_samples_and_unknown_observation(self):
        self.assertEqual(assess({i: (10, 0) for i in range(7)}, 7)["state"], "insufficient_evidence")
        self.assertEqual(assess({i: (10, 0) for i in range(8)}, 8)["state"], "insufficient_evidence")

    def test_incident_excluded_and_alert_advisory_only(self):
        windows = {i: (10, 0) for i in range(9)}
        windows[8] = (1000, 1)
        windows[9] = (100, 0)
        result = assess(windows, 9)
        self.assertEqual(result["samples"], 8)
        self.assertEqual(result["baseline_median"], 10)
        self.assertEqual(result["state"], "volume_alert")
        self.assertFalse(result["automatic_enforcement"])

    def test_freeze_and_reset(self):
        windows = {i: (10, 0) for i in range(8)}
        windows[105] = (10, 0)
        self.assertEqual(assess(windows, 105, freeze=8)["state"], "within_baseline")
        self.assertEqual(assess(windows, 105, start=100)["state"], "insufficient_evidence")
