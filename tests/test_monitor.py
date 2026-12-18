import unittest

from analyzer_app.monitor import Monitor


class MonitorTest(unittest.TestCase):
    def setUp(self):
        self.now = 0.0
        self.monitor = Monitor(clock=lambda: self.now)

    def test_waits_until_previous_scan_finishes_before_interval(self):
        self.assertIsNone(self.monitor.begin())
        self.monitor.enable(1)
        self.assertIsNotNone(self.monitor.begin())
        self.now = 600.0
        self.assertIsNone(self.monitor.begin())
        self.assertIsNone(self.monitor.begin(force=True))
        self.monitor.finish()
        self.now = 659.0
        self.assertIsNone(self.monitor.begin())
        self.now = 660.0
        self.assertIsNotNone(self.monitor.begin())

    def test_stop_signals_scan_and_disable_prevents_restart(self):
        self.monitor.enable(5)
        cancel = self.monitor.begin()
        self.monitor.disable()
        self.assertFalse(cancel.is_set())
        self.monitor.stop_scan()
        self.assertTrue(cancel.is_set())
        self.assertTrue(self.monitor.busy)
        self.monitor.finish()
        self.now = 10000.0
        self.assertIsNone(self.monitor.begin())
        self.assertIsNotNone(self.monitor.begin(force=True))

    def test_invalid_interval(self):
        with self.assertRaises(ValueError):
            self.monitor.enable(7)

    def test_finish_and_stop_with_no_scan_are_noops(self):
        self.monitor.enable(1)
        self.monitor.finish()
        self.monitor.stop_scan()
        self.assertFalse(self.monitor.busy)
        cancel = self.monitor.begin()
        self.assertIsNotNone(cancel)
        self.assertFalse(cancel.is_set())


if __name__ == "__main__":
    unittest.main()
