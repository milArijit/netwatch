"""Tests for tools/fault_suite.py. They use a fake Prometheus on 127.0.0.1 and a fake fault
tool, with every timing scaled down to fractions of a second. No Docker is needed.

    python -m unittest discover -s tests -v
"""

import json
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))

import fault_suite as fs  # noqa: E402


class FakeProm:
    """Pretends to be Prometheus: once a 'fault' is applied, alerts go pending then firing."""

    def __init__(self, alerts=(), pending=0.1, firing=0.3, seen=0.05, clear=0.1, never=False, always=False):
        self.alerts_spec = list(alerts)      # [(alertname, labels)]
        self.pending, self.firing, self.seen, self.clear = pending, firing, seen, clear
        self.never, self.always = never, always
        self.t_fault = self.t_revert = None
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                url = urlparse(self.path)
                if url.path == "/-/ready":
                    body = b"ready"
                elif url.path == "/api/v1/alerts":
                    body = json.dumps({"status": "success", "data": {"alerts": fake.current_alerts()}}).encode()
                elif url.path == "/api/v1/query":
                    parse_qs(url.query)
                    result = [{"metric": {}, "value": [0, "1"]}] if fake.fault_seen() else []
                    body = json.dumps({"status": "success", "data": {"result": result}}).encode()
                else:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.end_headers()
                self.wfile.write(body)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def active_for(self):
        """Seconds the fault has been active, or None if it is not (or has been cleared)."""
        if self.t_fault is None:
            return None
        if self.t_revert is not None and time.time() > self.t_revert + self.clear:
            return None
        return time.time() - self.t_fault

    def fault_seen(self):
        e = self.active_for()
        return e is not None and not self.never and e >= self.seen

    def current_alerts(self):
        def mk(name, labels, state):
            return {"labels": dict(labels, alertname=name), "state": state}
        if self.always:
            return [mk("ServiceDown", {"target": "web"}, "firing")]
        e = self.active_for()
        if e is None or self.never or e < self.pending:
            return []
        state = "firing" if e >= self.firing else "pending"
        return [mk(n, lab, state) for n, lab in self.alerts_spec]

    # what the patched fault tool does
    def apply(self, commands):
        if commands and commands[0][0] in ("stop", "hang", "slow", "open-port"):
            self.t_fault, self.t_revert = time.time(), None
        else:
            self.t_revert = time.time()
        return True, "", 0.01

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def fast_args():
    return fs.parse_args(["--poll", "0.02", "--jitter", "0", "--window", "1.2", "--settle", "0",
                          "--grace", "0.4", "--clean-timeout", "3", "--resolve-timeout", "3"])


def scenario(name):
    return next(s for s in fs.SCENARIOS if s.name == name)


class RunOnceTests(unittest.TestCase):
    def run_with(self, fake, name):
        try:
            with mock.patch.object(fs, "apply_fault", fake.apply):
                return fs.run_once(fs.Prom(fake.url), scenario(name), 1, fast_args())
        finally:
            fake.close()

    def test_detected_run_measures_pending_and_firing(self):
        row = self.run_with(FakeProm([("ServiceDown", {"target": "web"})]), "stop-web")
        self.assertEqual(row["outcome"], "detected")
        self.assertEqual(row["alert"], "ServiceDown")
        self.assertAlmostEqual(row["firing_s"], 0.3, delta=0.15)
        self.assertLess(row["pending_s"], row["firing_s"])
        self.assertLess(row["netwatch_s"], row["firing_s"])
        self.assertIsNotNone(row["recovery_s"])

    def test_missed_fault_is_reported_not_hidden(self):
        row = self.run_with(FakeProm([("ServiceDown", {"target": "web"})], never=True), "stop-web")
        self.assertEqual(row["outcome"], "MISSED")
        self.assertIsNone(row["firing_s"])

    def test_either_alert_counts_for_slow_800(self):
        row = self.run_with(FakeProm([("ServiceSlow", {"target": "web"})]), "slow-800")
        self.assertEqual(row["outcome"], "detected")
        self.assertEqual(row["alert"], "ServiceSlow")

    def test_all_requirements_must_fire(self):
        only_one = FakeProm([("UnexpectedOpenPort", {"target": "web", "port": "8081"})])
        row = self.run_with(only_one, "rogue-two")
        self.assertEqual(row["outcome"], "MISSED")

    def test_two_requirements_both_present(self):
        both = FakeProm([("UnexpectedOpenPort", {"target": "web", "port": "8081"}),
                         ("UnexpectedOpenPort", {"target": "web", "port": "8082"})])
        self.assertEqual(self.run_with(both, "rogue-two")["outcome"], "detected")

    def test_quiet_scenario_passes_when_nothing_fires(self):
        self.assertEqual(self.run_with(FakeProm(never=True), "slow-100")["outcome"], "quiet-ok")

    def test_quiet_scenario_flags_a_false_alarm(self):
        # an alert fires after the mild fault although none was wanted
        row = self.run_with(FakeProm([("ServiceDown", {"target": "web"})]), "slow-100")
        self.assertEqual(row["outcome"], "FALSE ALARM")
        self.assertIn("ServiceDown[web]", row["other_alerts"])

    def test_unsettled_lab_is_skipped_not_blamed_on_the_scenario(self):
        fake = FakeProm(always=True)
        try:
            with mock.patch.object(fs, "apply_fault", fake.apply):
                args = fast_args()
                args.clean_timeout = 0.3
                row = fs.run_once(fs.Prom(fake.url), scenario("slow-100"), 1, args)
        finally:
            fake.close()
        self.assertTrue(row["outcome"].startswith("skipped"))

    def test_failed_fault_command_is_not_counted_as_a_miss(self):
        fake = FakeProm([("ServiceDown", {"target": "web"})])
        try:
            with mock.patch.object(fs, "apply_fault", lambda cmds: (False, "no such container", 0.0)):
                row = fs.run_once(fs.Prom(fake.url), scenario("stop-web"), 1, fast_args())
        finally:
            fake.close()
        self.assertEqual(row["outcome"], "fault-error")


class PlanAndSummaryTests(unittest.TestCase):
    def test_quick_profile_is_the_four_core_faults_once(self):
        plan = fs.build_plan(fs.parse_args(["--profile", "quick"]))
        self.assertEqual(sorted(s.name for s, _ in plan), sorted(s.name for s in fs.SCENARIOS if s.core))
        self.assertEqual({r for _, r in plan}, {1})

    def test_standard_profile_repeats_only_core(self):
        plan = fs.build_plan(fs.parse_args([]))
        core_runs = [s.name for s, _ in plan if s.core]
        self.assertEqual(len(core_runs), 3 * sum(s.core for s in fs.SCENARIOS))
        self.assertEqual(len(plan), 3 * sum(s.core for s in fs.SCENARIOS) + sum(not s.core for s in fs.SCENARIOS))

    def test_scenario_names_are_unique_and_arguments_valid(self):
        names = [s.name for s in fs.SCENARIOS]
        self.assertEqual(len(names), len(set(names)))
        for s in fs.SCENARIOS:
            self.assertTrue(s.inject and s.revert, s.name)
            self.assertEqual(bool(s.expect), not s.quiet, s.name)

    def test_summary_rates(self):
        def row(name, outcome, fire=None):
            r = dict.fromkeys(fs.FIELDS)
            r.update(scenario=name, outcome=outcome, firing_s=fire)
            return r
        rows = [row("stop-web", "detected", 50), row("stop-web", "detected", 60), row("stop-web", "MISSED"),
                row("slow-100", "quiet-ok"), row("rogue-8081", "fault-error")]
        text = fs.summarise(rows)
        self.assertIn("Detection rate: 2/3 faults detected (67%)", text)
        self.assertIn("False alarms: 0 in 1 should-stay-quiet run(s)", text)
        self.assertIn("55", text)                      # median of 50 and 60
        self.assertIn("1 run(s) did not complete", text)


if __name__ == "__main__":
    unittest.main()
