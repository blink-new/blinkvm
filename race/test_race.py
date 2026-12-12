"""Offline tests for race.py: no key, no network."""

import unittest

import race


class Percentile(unittest.TestCase):
    def test_nearest_rank_is_a_measured_sample(self):
        s = [5.0, 1.0, 3.0, 2.0, 4.0]
        self.assertEqual(race.percentile(s, 50), 3.0)
        self.assertEqual(race.percentile(s, 95), 5.0)
        self.assertIsNone(race.percentile([], 50))

    def test_one_sample(self):
        self.assertEqual(race.percentile([7.5], 95), 7.5)


class Format(unittest.TestCase):
    def test_ms_and_seconds(self):
        self.assertEqual(race.fmt_ms(None), "-")
        self.assertEqual(race.fmt_ms(412.4), "412 ms")
        self.assertEqual(race.fmt_ms(1530.0), "1.53 s")

    def test_table_counts_every_step(self):
        res = race.Result()
        res.ms["create"] = [400.0, 600.0]
        res.errors["pause"] = ["HTTP 500: boom"]
        out = race.table(res)
        for step in race.STEPS:
            self.assertIn(step, out)
        self.assertIn("600 ms", out)
        line = next(l for l in out.splitlines() if l.startswith("pause"))
        self.assertTrue(line.rstrip().endswith("1"))


class Cost(unittest.TestCase):
    def test_running_seconds_at_list_price(self):
        res = race.Result()
        res.running_s = 3600
        usd = race.cost(res, 2, 2, {"vcpu_s": 0.000006, "gib_s": 0.000002})
        self.assertAlmostEqual(usd, 0.0576)


class Args(unittest.TestCase):
    def test_defaults(self):
        a = race.parse_args([])
        self.assertEqual(a.runs, 20)
        self.assertEqual(a.parallel, 1)

    def test_rejects_zero_runs(self):
        with self.assertRaises(SystemExit):
            race.parse_args(["--runs", "0"])


class Labels(unittest.TestCase):
    def test_cleanup_deletes_only_this_runs_label(self):
        calls = []

        class FakeApi:
            def call(self, method, path, body=None, raw=None, query=None, headers=None):
                calls.append((method, path))
                if method == "GET":
                    return (
                        b'{"sandboxes": [{"id": "a", "labels": {"blinkvm-race": "r1"}, "status": "running"},'
                        b' {"id": "b", "labels": {"blinkvm-race": "other"}, "status": "running"}]}'
                    )
                return b"{}"

        r = race.Race(FakeApi(), "r1", None)
        r.live.add("c")
        self.assertEqual(r.cleanup(), 0)
        deleted = sorted(p for m, p in calls if m == "DELETE")
        self.assertEqual(deleted, ["/v1/sandboxes/a", "/v1/sandboxes/c"])


if __name__ == "__main__":
    unittest.main()
