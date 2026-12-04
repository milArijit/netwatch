#!/usr/bin/env python3
"""Automated fault-injection suite for the NetWatch Docker lab.

For every scenario it: waits for the lab to be quiet, injects a fault with tools/fault.py,
polls Prometheus once a second until the matching alert is FIRING (or the time window
runs out), undoes the fault, waits for the alert to clear, then moves on. Every run goes
into a CSV file and a summary table is printed, ready to paste into the report.

    python tools/fault_suite.py --list                  # show every scenario
    python tools/fault_suite.py --profile quick         # 4 core faults, 1 run each
    python tools/fault_suite.py                         # standard: core faults x3, the rest x1
    python tools/fault_suite.py --profile full          # every scenario x3
    python tools/fault_suite.py --only stop-web,rogue-8081 --runs 5
    python tools/fault_suite.py --soak 15               # 15 minutes with NO faults: count false alarms

Needs only Python 3 (standard library) and the lab running (docker compose up -d).

How a delay is measured
  "Fault in effect" is the moment the fault.py command returns. From there the suite polls
  Prometheus every second (--poll). pending_s and firing_s are the first polls that show the
  alert PENDING and FIRING. netwatch_s is the first poll where the raw metric shows the fault
  (the collector saw it and Prometheus scraped it); blackbox_s is the same for the blackbox
  exporter. Resolution is about one second. A random 0-15 s pause before each injection makes
  the runs land on different points of the 15 s collect / scrape / evaluate cycles.

Scenarios marked "should stay quiet" check for FALSE ALARMS; the rest count towards the
detection rate. A scenario where the fault command itself fails is reported as fault-error
and is NOT counted as a miss.
"""
from __future__ import annotations

import argparse
import csv
import json
import random
import statistics
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
FAULT_TOOL = HERE / "fault.py"


class LabError(Exception):
    """The lab is in a state the suite cannot safely continue from."""


# --------------------------------------------------------------------------- #
# Scenarios
# --------------------------------------------------------------------------- #

def alert(name: str, **labels) -> tuple:
    return (name, labels)


@dataclass
class Scenario:
    name: str
    what: str
    inject: list          # list of fault.py argument lists, run in order
    revert: list
    expect: list          # every item must fire; each item is a list of acceptable alerts
    netwatch: str = ""    # PromQL that returns something once NetWatch has seen the fault
    blackbox: str = ""    # same, for the blackbox exporter (empty: it cannot see this fault)
    core: bool = False
    quiet: bool = False   # no alert is wanted; the run looks for false alarms
    note: str = ""


def _down(t):
    return f'netwatch_service_up{{target="{t}"}} == 0'


def _port(t, p):
    return f'netwatch_unexpected_open_port{{target="{t}",port="{p}"}} == 1'


BB_WEB = 'probe_success{job="blackbox_http"} == 0'


def _bb_tcp(instance):
    return f'probe_success{{job="blackbox_tcp",instance="{instance}"}} == 0'


def _rogue(name, port, target="web", core=False, note=""):
    return Scenario(
        name, f"rogue listener on port {port} of {target}",
        [["open-port", str(port), target]], [["close-port", str(port), target]],
        [[alert("UnexpectedOpenPort", target=target, port=str(port))]],
        _port(target, port), core=core, note=note)


SCENARIOS = [
    Scenario("stop-web", "web container stopped", [["stop", "web"]], [["start", "web"]],
             [[alert("ServiceDown", target="web")]], _down("web"), BB_WEB, core=True),
    Scenario("stop-ssh", "ssh container stopped (a TCP service)", [["stop", "ssh"]], [["start", "ssh"]],
             [[alert("ServiceDown", target="ssh")]], _down("ssh"), _bb_tcp("ssh:2222")),
    Scenario("stop-db", "database container stopped (a TCP service)", [["stop", "db"]], [["start", "db"]],
             [[alert("ServiceDown", target="db")]], _down("db"), _bb_tcp("db:5432")),
    Scenario("hang-web", "web paused: accepts the connection, never answers", [["hang", "web"]], [["unhang", "web"]],
             [[alert("ServiceDown", target="web")]], _down("web"), BB_WEB, core=True),
    Scenario("hang-ssh", "ssh paused", [["hang", "ssh"]], [["unhang", "ssh"]],
             [[alert("ServiceDown", target="ssh")]], _down("ssh"), _bb_tcp("ssh:2222"),
             note="predicted blind spot: a paused container still completes TCP handshakes, so a connect-only check may not notice"),
    Scenario("hang-db", "database paused", [["hang", "db"]], [["unhang", "db"]],
             [[alert("ServiceDown", target="db")]], _down("db"), _bb_tcp("db:5432"),
             note="predicted blind spot, as hang-ssh"),
    Scenario("slow-100", "100 ms delay: below the 0.5 s threshold", [["slow", "100"]], [["fast"]], [],
             quiet=True, note="should stay quiet: degraded but within tolerance"),
    Scenario("slow-400", "400 ms delay on web (check takes about 0.8 s)", [["slow", "400"]], [["fast"]],
             [[alert("ServiceSlow", target="web")]], 'netwatch_service_response_seconds{target="web"} > 0.5',
             'probe_duration_seconds{job="blackbox_http"} > 0.5', core=True),
    Scenario("slow-800", "800 ms delay on web (check takes about 1.6 s)", [["slow", "800"]], [["fast"]],
             [[alert("ServiceDown", target="web"), alert("ServiceSlow", target="web")]],
             f'{_down("web")} or netwatch_service_response_seconds{{target="web"}} > 0.5', "",
             note="the 1 s check timeout is shorter than the delayed reply, so ServiceDown is expected rather than ServiceSlow"),
    _rogue("rogue-8081", 8081, core=True),
    _rogue("rogue-23", 23, note="low port inside 1-1024"),
    _rogue("rogue-6379", 6379, note="Redis port, in the default scan list"),
    _rogue("rogue-4444", 4444, note="predicted miss: outside the default scan range"),
    Scenario("rogue-two", "two rogue listeners at once (8081 and 8082)",
             [["open-port", "8081"], ["open-port", "8082"]], [["close-port", "8081"], ["close-port", "8082"]],
             [[alert("UnexpectedOpenPort", target="web", port="8081")],
              [alert("UnexpectedOpenPort", target="web", port="8082")]],
             'netwatch_unexpected_open_ports{target="web"} >= 2'),
    _rogue("rogue-ssh", 8081, target="ssh", note="uses nc inside the ssh image: untested there"),
    _rogue("rogue-db", 8081, target="db", note="uses nc inside the db image: untested there"),
    Scenario("combo", "database down AND a rogue port on web at the same time",
             [["stop", "db"], ["open-port", "8081"]], [["close-port", "8081"], ["start", "db"]],
             [[alert("ServiceDown", target="db")], [alert("UnexpectedOpenPort", target="web", port="8081")]],
             f'{_down("db")}'),
]


# --------------------------------------------------------------------------- #
# Talking to Prometheus and to the lab
# --------------------------------------------------------------------------- #

class Prom:
    def __init__(self, base: str) -> None:
        self.base = base.rstrip("/")

    def _get(self, path: str, **params):
        url = self.base + path + ("?" + urllib.parse.urlencode(params) if params else "")
        with urllib.request.urlopen(url, timeout=5) as resp:
            return json.load(resp)

    def ready(self) -> bool:
        try:
            with urllib.request.urlopen(self.base + "/-/ready", timeout=5) as resp:
                return resp.status == 200
        except OSError:
            return False

    def alerts(self) -> list:
        return self._get("/api/v1/alerts")["data"]["alerts"]

    def holds(self, promql: str) -> bool:
        return bool(self._get("/api/v1/query", query=promql)["data"]["result"])


def matches(a: dict, name: str, labels: dict) -> bool:
    got = a.get("labels", {})
    return got.get("alertname") == name and all(got.get(k) == v for k, v in labels.items())


def apply_fault(commands: list) -> tuple:
    """Run fault.py once per command. Returns (ok, output, seconds taken)."""
    started = time.time()
    for cmd in commands:
        r = subprocess.run([sys.executable, str(FAULT_TOOL), *cmd], cwd=PROJECT,
                           capture_output=True, text=True)
        if r.returncode != 0:
            return False, r.stdout + r.stderr, time.time() - started
    return True, "", time.time() - started


def wait_until(cond, timeout: float, poll: float, stable: int = 1) -> bool:
    end, good = time.time() + timeout, 0
    while time.time() < end:
        try:
            good = good + 1 if cond() else 0
        except OSError:
            good = 0
        if good >= stable:
            return True
        time.sleep(poll)
    return False


# --------------------------------------------------------------------------- #
# One run
# --------------------------------------------------------------------------- #

FIELDS = ["scenario", "round", "outcome", "pending_s", "firing_s", "alert", "netwatch_s",
          "blackbox_s", "recovery_s", "inject_s", "other_alerts", "started"]


def observe(prom: Prom, sc: Scenario, args) -> tuple:
    t0 = time.time()
    seen = [dict() for _ in sc.expect]
    nw = bb = done_at = None
    stray_firing: set = set()
    wanted = [a for alts in sc.expect for a in alts]
    while True:
        now = time.time() - t0
        if now > args.window:
            break
        alerts = prom.alerts()
        for rec, alts in zip(seen, sc.expect):
            for a in alerts:
                if any(matches(a, n, lab) for n, lab in alts):
                    rec.setdefault("pending", now)
                    if a["state"] == "firing":
                        rec.setdefault("firing", now)
                        rec.setdefault("alert", a["labels"].get("alertname"))
        for a in alerts:
            if a["state"] == "firing" and not any(matches(a, n, lab) for n, lab in wanted):
                stray_firing.add(f'{a["labels"].get("alertname")}[{a["labels"].get("target", "")}]')
        if nw is None and sc.netwatch and prom.holds(sc.netwatch):
            nw = now
        if bb is None and sc.blackbox and prom.holds(sc.blackbox):
            bb = now
        detected = bool(sc.expect) and all("firing" in r for r in seen)
        if detected and done_at is None:
            done_at = now
        if detected and (((nw is not None or not sc.netwatch) and (bb is not None or not sc.blackbox))
                         or now - done_at > args.grace):
            break
        time.sleep(args.poll)
    return seen, nw, bb, stray_firing


def run_once(prom: Prom, sc: Scenario, rnd: int, args) -> dict:
    row = dict.fromkeys(FIELDS)
    row.update(scenario=sc.name, round=rnd, started=datetime.now().isoformat(timespec="seconds"))

    def quiet_lab() -> bool:
        return (not prom.alerts()
                and not (sc.netwatch and prom.holds(sc.netwatch))
                and not (sc.blackbox and prom.holds(sc.blackbox)))

    if not wait_until(quiet_lab, args.clean_timeout, args.poll, stable=3):
        row["outcome"] = "skipped (lab did not settle)"
        return row
    time.sleep(random.uniform(0, args.jitter))

    ok, output, secs = apply_fault(sc.inject)
    row["inject_s"] = round(secs, 1)
    if not ok:
        row["outcome"] = "fault-error"
        row["other_alerts"] = output.strip().replace("\n", " ")[-160:]
        apply_fault(sc.revert)
        return row

    seen, nw, bb, stray = observe(prom, sc, args)
    reverted, _, _ = apply_fault(sc.revert)
    t_rev = time.time()
    if not reverted:
        raise LabError(f"could not undo '{sc.name}'. Run: python tools/fault.py reset")

    detected = bool(sc.expect) and all("firing" in r for r in seen)
    if sc.quiet:
        row["outcome"] = "FALSE ALARM" if stray else "quiet-ok"
    else:
        row["outcome"] = "detected" if detected else "MISSED"
    if detected:
        row["pending_s"] = round(max(r.get("pending", 0) for r in seen), 1)
        row["firing_s"] = round(max(r["firing"] for r in seen), 1)
        row["alert"] = "+".join(sorted({r["alert"] for r in seen}))
    row["netwatch_s"] = None if nw is None else round(nw, 1)
    row["blackbox_s"] = None if bb is None else round(bb, 1)
    row["other_alerts"] = ", ".join(sorted(stray))

    if detected or stray:
        if wait_until(lambda: not prom.alerts(), args.resolve_timeout, args.poll):
            row["recovery_s"] = round(time.time() - t_rev, 1)
    time.sleep(args.settle)
    return row


# --------------------------------------------------------------------------- #
# Plan, summary, soak
# --------------------------------------------------------------------------- #

def build_plan(args) -> list:
    names = {n.strip() for n in args.only.split(",")} if args.only else None
    unknown = (names or set()) - {s.name for s in SCENARIOS}
    if unknown:
        sys.exit(f"unknown scenario(s): {', '.join(sorted(unknown))}. Use --list.")
    chosen = [s for s in SCENARIOS if names is None or s.name in names]
    if names is None and args.profile == "quick":
        chosen = [s for s in chosen if s.core]

    def reps(s: Scenario) -> int:
        return args.runs or {"quick": 1, "standard": 3 if s.core else 1, "full": 3}[args.profile]

    plan = []
    for rnd in range(1, max(reps(s) for s in chosen) + 1):
        batch = [s for s in chosen if reps(s) >= rnd]
        random.shuffle(batch)  # random order inside each round: no scenario always follows the same one
        plan += [(s, rnd) for s in batch]
    return plan


def _med(values):
    values = [v for v in values if v is not None]
    return statistics.median(values) if values else None


def _f(v) -> str:
    return "-" if v is None else f"{v:.0f}"


def summarise(rows: list) -> str:
    by_name = {s.name: s for s in SCENARIOS}
    lines = ["| Scenario | Runs | Result | Median fire (s) | Range (s) | NetWatch saw (s) | Blackbox saw (s) | Recovery (s) |",
             "|---|---|---|---|---|---|---|---|"]
    alert_n = alert_hit = quiet_n = quiet_bad = errors = 0
    missed = []
    for name in dict.fromkeys(r["scenario"] for r in rows):
        rs = [r for r in rows if r["scenario"] == name]
        sc = by_name.get(name)
        counted = [r for r in rs if r["outcome"] in ("detected", "MISSED", "quiet-ok", "FALSE ALARM")]
        errors += len(rs) - len(counted)
        if sc and sc.quiet:
            bad = sum(r["outcome"] == "FALSE ALARM" for r in counted)
            quiet_n += len(counted)
            quiet_bad += bad
            result = f"{len(counted) - bad}/{len(counted)} stayed quiet"
        else:
            hit = sum(r["outcome"] == "detected" for r in counted)
            alert_n += len(counted)
            alert_hit += hit
            result = f"{hit}/{len(counted)} detected"
            if counted and hit < len(counted):
                missed.append(name)
        fires = [r["firing_s"] for r in counted if r["firing_s"] is not None]
        rng = f"{min(fires):.0f}-{max(fires):.0f}" if fires else "-"
        lines.append(f"| {name} | {len(rs)} | {result} | {_f(_med(fires))} | {rng} | "
                     f"{_f(_med([r['netwatch_s'] for r in counted]))} | {_f(_med([r['blackbox_s'] for r in counted]))} | "
                     f"{_f(_med([r['recovery_s'] for r in counted]))} |")
    lines.append("")
    if alert_n:
        lines.append(f"Detection rate: {alert_hit}/{alert_n} faults detected ({100 * alert_hit / alert_n:.0f}%).")
    if quiet_n:
        lines.append(f"False alarms: {quiet_bad} in {quiet_n} should-stay-quiet run(s).")
    if missed:
        lines.append(f"Not (always) detected: {', '.join(missed)}.")
    if errors:
        lines.append(f"{errors} run(s) did not complete (fault-error or lab did not settle); not counted.")
    return "\n".join(lines)


def soak(prom: Prom, minutes: float, args) -> str:
    print(f"Soak: watching {minutes:g} minutes with no faults injected. Leave the lab alone.")
    end = time.time() + minutes * 60
    incidents: dict = {}
    while time.time() < end:
        for a in prom.alerts():
            lab = a["labels"]
            key = (lab.get("alertname"), lab.get("target", ""), lab.get("port", ""))
            inc = incidents.setdefault(key, {"firing": False})
            inc["firing"] |= a["state"] == "firing"
        time.sleep(args.soak_poll)
    fired = [k for k, v in incidents.items() if v["firing"]]
    per_hour = len(fired) / (minutes / 60) if minutes else 0
    text = (f"Soak result: {minutes:g} min, {len(incidents)} alert incident(s) seen, "
            f"{len(fired)} reached FIRING ({per_hour:.1f} false alarms/hour).")
    if fired:
        text += " Fired: " + ", ".join(f"{n}[{t}{':' + p if p else ''}]" for n, t, p in fired) + "."
    return text


# --------------------------------------------------------------------------- #
# Command line
# --------------------------------------------------------------------------- #

def parse_args(argv=None):
    p = argparse.ArgumentParser(description="Automated fault-injection suite for the NetWatch lab")
    p.add_argument("--prometheus", default="http://localhost:9090")
    p.add_argument("--profile", choices=["quick", "standard", "full"], default="standard")
    p.add_argument("--only", help="comma-separated scenario names (see --list)")
    p.add_argument("--runs", type=int, help="runs per scenario, overriding the profile")
    p.add_argument("--list", action="store_true", help="list scenarios and exit")
    p.add_argument("--soak", type=float, metavar="MINUTES", help="watch for false alarms with no faults")
    p.add_argument("--window", type=float, default=150, help="seconds to wait for each alert (default 150)")
    p.add_argument("--poll", type=float, default=1.0)
    p.add_argument("--jitter", type=float, default=15, help="max random pause before each injection")
    p.add_argument("--settle", type=float, default=10, help="pause after each run")
    p.add_argument("--grace", type=float, default=20, help="extra seconds after the alert fires to see NetWatch/blackbox")
    p.add_argument("--clean-timeout", type=float, default=180, dest="clean_timeout")
    p.add_argument("--resolve-timeout", type=float, default=120, dest="resolve_timeout")
    p.add_argument("--soak-poll", type=float, default=5, dest="soak_poll")
    p.add_argument("--out", default=str(PROJECT / "results"), help="folder for the CSV and summary")
    p.add_argument("--seed", type=int, help="fix the random order and pauses")
    return p.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    if args.list:
        for s in SCENARIOS:
            kind = "quiet" if s.quiet else "alert"
            print(f"{s.name:<12} {'core ' if s.core else '     '}{kind:<6} {s.what}" + (f"\n{'':<24}note: {s.note}" if s.note else ""))
        return 0
    if args.seed is not None:
        random.seed(args.seed)

    prom = Prom(args.prometheus)
    if not prom.ready():
        sys.exit(f"Prometheus is not answering at {args.prometheus}. Start the lab: docker compose up -d")

    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    if args.soak:
        text = soak(prom, args.soak, args)
        print(text)
        (out / f"soak-{stamp}.txt").write_text(text + "\n", encoding="utf-8")
        return 0

    plan = build_plan(args)
    est = len(plan) * (args.jitter / 2 + 75 + args.settle) / 60
    print(f"{len(plan)} run(s) planned, roughly {est:.0f} minutes (more if some faults are missed). Ctrl+C stops safely.\n")
    rows: list = []
    csv_path = out / f"fault-suite-{stamp}.csv"
    try:
        for i, (sc, rnd) in enumerate(plan, 1):
            print(f"[{i:>2}/{len(plan)}] {sc.name:<11} round {rnd}: {sc.what} ...", flush=True)
            row = run_once(prom, sc, rnd, args)
            rows.append(row)
            print(f"        {row['outcome']}  pending {_f(row['pending_s'])} s  firing {_f(row['firing_s'])} s  "
                  f"| NetWatch saw {_f(row['netwatch_s'])} s  blackbox saw {_f(row['blackbox_s'])} s  "
                  f"| recovered {_f(row['recovery_s'])} s", flush=True)
    except KeyboardInterrupt:
        print("\nInterrupted.")
    except (LabError, OSError) as exc:
        print(f"\nStopped: {exc}")
    finally:
        print("\nRestoring the lab (fault.py reset) ...")
        apply_fault([["reset"]])
        if rows:
            with csv_path.open("w", newline="", encoding="utf-8") as fh:
                w = csv.DictWriter(fh, fieldnames=FIELDS)
                w.writeheader()
                w.writerows(rows)
    if rows:
        table = summarise(rows)
        (out / f"fault-suite-{stamp}-summary.md").write_text(table + "\n", encoding="utf-8")
        print("\n" + table + f"\n\nRaw data: {csv_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
