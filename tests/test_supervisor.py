import unittest

from start import restart_delay


class SupervisorTests(unittest.TestCase):
    def test_restart_delay_grows_exponentially(self):
        self.assertEqual([restart_delay(n) for n in range(1, 5)], [1, 2, 4, 8])

    def test_restart_delay_is_capped(self):
        self.assertEqual(restart_delay(20), 60)

    def test_no_failures_means_no_delay(self):
        self.assertEqual(restart_delay(0), 0)


if __name__ == "__main__":
    unittest.main()
