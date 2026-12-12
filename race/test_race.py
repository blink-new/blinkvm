"""Offline tests for race.py: percentiles, cost, the report and key scrubbing. No network, no SDKs."""

import unittest

import race


def result(provider, ms, errors=None, vcpus=2.0, gib=2.0, running_s=100.0):
    r = race.Result(provider=provider)
    for s in race.STEPS:
        r.times[s] = list(ms)
    for s, msgs in (errors or {}).items():
        r.errors[s] = list(msgs)
    r.vcpus, r.memory_gib, r.running_s = vcpus, gib, running_s
    r.runs = len(ms) + max((len(v) for v in (errors or {}).values()), default=0)
    r.runs_ok = len(ms)
    return r


META = {
    "date": "2026-01-01 00:00 UTC",
    "n": 20,
    "template": "base",
    "client": "test",
    "sdks": "e2b test",
    "prices": race.PRICES,
    "providers": ["blinkvm", "e2b"],
    "daytona_snapshot": None,
}


class Tests(unittest.TestCase):
    def test_nearest_rank_percentiles(self):
        v = list(range(1, 21))
        self.assertEqual(race.pct(v, 50), 10)
        self.assertEqual(race.pct(v, 95), 19)
        self.assertEqual(race.pct([7], 95), 7)
        self.assertIsNone(race.pct([], 50))

    def test_cost_at_list_price(self):
        c, h = race.cost_of(result("e2b", [1], running_s=3600), race.PRICES["e2b"])
        # 2 vCPU x $0.000014 + 2 GiB x $0.0000045, for one hour.
        self.assertAlmostEqual(h, 0.1332, places=6)
        self.assertAlmostEqual(c, 0.1332, places=6)
        c, h = race.cost_of(result("blinkvm", [1], running_s=3600), race.PRICES["blinkvm"])
        self.assertAlmostEqual(h, 0.1152, places=6)

    def test_unknown_size_has_no_cost(self):
        self.assertEqual(race.cost_of(result("e2b", [1], vcpus=None), race.PRICES["e2b"]), (None, None))

    def test_report_shows_errors_and_counts(self):
        out = race.report(
            [result("blinkvm", [100, 200]), result("e2b", [50], errors={"create": ["Boom: quota"]})],
            META,
        )
        self.assertIn("| create | 100 ms / 200 ms | 50 ms / 50 ms (1 failed) |", out)
        self.assertIn("- E2B create: Boom: quota", out)
        self.assertIn("| runs with no error | 2/2 | 1/2 |", out)
        self.assertIn("| list price per hour at 2 vCPU / 2 GiB | $0.1152 | $0.1332 |", out)

    def test_scrubber_removes_keys(self):
        s = race.Scrubber(["odr_sk_secret", "", "e2b_secret"])
        self.assertEqual(s("401 for odr_sk_secret and e2b_secret"), "401 for <key> and <key>")


    def test_payload_is_one_kib(self):
        self.assertEqual(len(race.PAYLOAD.encode()), 1024)


if __name__ == "__main__":
    unittest.main()
