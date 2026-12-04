#!/usr/bin/env python3
"""Time NetWatch's detection of faults injected by hand on a physical switch.

The Docker suite (tools/fault_suite.py) injects its own faults, so it can timestamp
the injection precisely. A physical switch has to be driven by hand over the console
cable, so this script does the timing instead: it tells you what to type, you press
Enter here at the same moment you press Enter on the switch, and it then polls the
Prometheus API once a second until the alert fires. It times the recovery the same way.

It writes the same CSV columns as fault_suite.py, so the switch runs and the Docker
runs can be compared directly in the report.

    py tools/switch_timing.py --list
    py tools/switch_timing.py http-down
    py tools/switch_timing.py --all --rounds 3

Timing accuracy: the only hand-made measurement is the moment you press Enter here,
which is worth perhaps half a second. Everything after that is machine-timed. That is
the difference between this and the stopwatch figure from the November pilot.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

PROJECT = Path(__file__).resolve().parent.parent
TARGET = "switch"

FIELDS = ["scenario", "round", "outcome", "pending_s", "firing_s", "alert", "netwatch_s",
          "blackbox_s", "recovery_s", "inject_s", "other_alerts", "started", "mechanism"]


# --------------------------------------------------------------------------- #
# Scenarios
# --------------------------------------------------------------------------- #

@dataclass
class Scenario:
    name: str
    what: str
    inject: list          # console lines to type, in order
    revert: list
    alertname: str
    labels: dict = field(default_factory=dict)
    netwatch: str = ""    # PromQL that becomes true once the collector itself has seen it
    note: str = ""
    # Labels that mark an alert as belonging to this test, so other alerts in the
    # Docker lab are ignored. Active-probe scenarios are identified by the target
    # label NetWatch sets; SNMP scenarios by the scrape job name.
    scope: dict = field(default_factory=lambda: {"target": TARGET})
    mechanism: str = "active probe"


SCENARIOS = [
    Scenario(
        "http-down", "the monitored HTTP service is turned off",
        ["configure terminal", "no ip http server", "end"],
        ["configure terminal", "ip http server", "end"],
        "ServiceDown", {"target": TARGET},
        f'netwatch_service_up{{target="{TARGET}"}} == 0',
        note="the switch stays reachable; only the service goes away"),
    Scenario(
        "host-down", "the whole switch becomes unreachable (VLAN 1 shut down)",
        ["configure terminal", "interface vlan 1", "shutdown", "end"],
        ["configure terminal", "interface vlan 1", "no shutdown", "end"],
        "ServiceDown", {"target": TARGET},
        f'netwatch_service_up{{target="{TARGET}"}} == 0',
        note="DO THIS ON THE CONSOLE CABLE ONLY. It drops any network session to the switch"),
    Scenario(
        "rogue-telnet", "a rogue listener appears on port 23 (telnet enabled on the vty lines)",
        ["configure terminal", "line vty 0 15", "transport input telnet", "end"],
        ["configure terminal", "line vty 0 15", "transport input none", "end"],
        "UnexpectedOpenPort", {"target": TARGET, "port": "23"},
        f'netwatch_unexpected_open_port{{target="{TARGET}",port="23"}} == 1',
        note="run the baseline command 'transport input none' once before you start"),
    Scenario(
        "link-down", "a link fails on a port that is still administratively up (seen over SNMP)",
        ["configure terminal", "interface <LOOP-A>", "shutdown", "end"],
        ["configure terminal", "interface <LOOP-A>", "no shutdown", "end"],
        "InterfaceDown", {},
        'ifOperStatus{job="snmp_switch"} == 2 and on(instance, job, ifIndex) '
        'ifAdminStatus{job="snmp_switch"} == 1',
        note="needs the SNMP exporter and the two looped ports. Shutting LOOP-A takes the "
             "link down on LOOP-B, which stays administratively up: that is a link failure, "
             "not a configuration change",
        scope={"job": "snmp_switch"},
        mechanism="SNMP poll"),
]

BY_NAME = {s.name: s for s in SCENARIOS}


# --------------------------------------------------------------------------- #
# Talking to Prometheus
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


def ours(a: dict, sc: "Scenario") -> bool:
    """True when this alert belongs to the test in hand, not to the Docker lab."""
    got = a.get("labels", {})
    return all(got.get(k) == v for k, v in sc.scope.items())


# --------------------------------------------------------------------------- #
# One run
# --------------------------------------------------------------------------- #

def banner(lines: list, title: str) -> None:
    print(f"\n  {title}")
    for ln in lines:
        print(f"      {ln}")


def confirm(prompt: str) -> float:
    """Block until Enter, then return the moment it was pressed."""
    try:
        input(f"\n  {prompt} ")
    except EOFError:
        raise KeyboardInterrupt
    return time.time()


def settle(prom: Prom, sc: Scenario, limit: float, poll: float) -> bool:
    """Wait until nothing is alerting for the switch and NetWatch sees it as healthy."""
    end = time.time() + limit
    good = 0
    while time.time() < end:
        try:
            quiet = (not [a for a in prom.alerts() if ours(a, sc)]
                     and not (sc.netwatch and prom.holds(sc.netwatch)))
        except OSError:
            quiet = False
        good = good + 1 if quiet else 0
        if good >= 3:
            return True
        time.sleep(poll)
    return False


def observe(prom: Prom, sc: Scenario, t0: float, window: float, poll: float, grace: float) -> dict:
    """Poll until the expected alert fires. Returns what was seen and when."""
    seen: dict = {}
    stray: set = set()
    done_at = None
    while True:
        now = time.time() - t0
        if now > window:
            break
        try:
            alerts = prom.alerts()
        except OSError:
            time.sleep(poll)
            continue
        for a in alerts:
            if matches(a, sc.alertname, sc.labels):
                seen.setdefault("pending", now)
                if a["state"] == "firing":
                    seen.setdefault("firing", now)
                    seen.setdefault("alert", a["labels"].get("alertname"))
            elif ours(a, sc) and a["state"] == "firing":
                stray.add(f'{a["labels"].get("alertname")}[{a["labels"].get("port", "")}]')
        if "netwatch" not in seen and sc.netwatch:
            try:
                if prom.holds(sc.netwatch):
                    seen["netwatch"] = now
            except OSError:
                pass
        if "firing" in seen:
            if done_at is None:
                done_at = now
            if "netwatch" in seen or not sc.netwatch or now - done_at > grace:
                break
        print(f"      waiting ... {now:5.1f} s", end="\r", flush=True)
        time.sleep(poll)
    print(" " * 40, end="\r")
    seen["stray"] = stray
    return seen


def run_once(prom: Prom, sc: Scenario, rnd: int, args) -> dict:
    row = dict.fromkeys(FIELDS)
    row.update(scenario=sc.name, round=rnd, mechanism=sc.mechanism,
               started=datetime.now().isoformat(timespec="seconds"))

    print(f"\n{'=' * 70}\n  {sc.name}  (round {rnd}) — {sc.what}")
    if sc.note:
        print(f"  Note: {sc.note}")

    print("\n  Waiting for the lab to be quiet before starting ...")
    if not settle(prom, sc, args.clean_timeout, args.poll):
        print("  The switch is still alerting or still looks down. Skipping this run.")
        print("  Check: is the collector running? Does 'ping 192.168.10.2' answer?")
        row["outcome"] = "skipped (lab did not settle)"
        return row
    print("  Quiet. Ready.")

    banner(sc.inject, "Type these on the switch console, then come back here:")
    t0 = confirm("Press Enter AT THE MOMENT you press Enter on the switch's last command.")

    seen = observe(prom, sc, t0, args.window, args.poll, args.grace)
    detected = "firing" in seen

    if detected:
        row.update(outcome="detected",
                   pending_s=round(seen["pending"], 1),
                   firing_s=round(seen["firing"], 1),
                   alert=seen.get("alert"))
        line = (f"  DETECTED   pending {seen['pending']:.1f} s"
                f"   firing {seen['firing']:.1f} s")
        if "netwatch" in seen:
            line += f"   NetWatch saw it at {seen['netwatch']:.1f} s"
        print(line)
    else:
        row["outcome"] = "MISSED"
        print(f"  NOT DETECTED within {args.window:.0f} s.")

    if "netwatch" in seen:
        row["netwatch_s"] = round(seen["netwatch"], 1)
    row["other_alerts"] = ", ".join(sorted(seen["stray"]))

    banner(sc.revert, "Now undo it on the switch console:")
    t_rev = confirm("Press Enter once you have typed the last undo command.")

    if detected or seen["stray"]:
        print("  Waiting for the alert to clear ...")
        end = time.time() + args.resolve_timeout
        while time.time() < end:
            try:
                if not [a for a in prom.alerts() if ours(a, sc)]:
                    row["recovery_s"] = round(time.time() - t_rev, 1)
                    print(f"  Recovered after {row['recovery_s']} s.")
                    break
            except OSError:
                pass
            time.sleep(args.poll)
        else:
            print("  Alert had not cleared in time. Check the switch is back to normal.")
    return row


# --------------------------------------------------------------------------- #
# Summary and entry point
# --------------------------------------------------------------------------- #

def summarise(rows: list) -> str:
    done = [r for r in rows if r["outcome"] in ("detected", "MISSED")]
    det = [r for r in done if r["outcome"] == "detected"]
    out = ["| Scenario | Mechanism | Runs | Detected | Alert | Alert delay (s) |",
           "| --- | --- | --- | --- | --- | --- |"]
    for sc in SCENARIOS:
        mine = [r for r in done if r["scenario"] == sc.name]
        if not mine:
            continue
        hit = [r for r in mine if r["outcome"] == "detected"]
        times = sorted(r["firing_s"] for r in hit)
        shown = ", ".join(f"{t:.1f}" for t in times) if times else "not detected"
        out.append(f"| {sc.name} | {sc.mechanism} | {len(mine)} | {len(hit)} | "
                   f"{hit[0]['alert'] if hit else 'none'} | {shown} |")
    if done:
        out.append("")
        out.append(f"Detected {len(det)} of {len(done)} injected faults "
                   f"({100 * len(det) / len(done):.1f}%).")
    if det:
        times = sorted(r["firing_s"] for r in det)
        mid = times[len(times) // 2] if len(times) % 2 else (
            times[len(times) // 2 - 1] + times[len(times) // 2]) / 2
        out.append(f"Alert delay: min {min(times):.1f} s, median {mid:.1f} s, max {max(times):.1f} s.")
    stray = [r for r in done if r["other_alerts"]]
    out.append(f"Unexpected alerts: {len(stray)} run(s).")
    return "\n".join(out)


def parse_args(argv=None):
    p = argparse.ArgumentParser(description="Time NetWatch against a physical switch.")
    p.add_argument("scenarios", nargs="*", help="scenario names (default: all)")
    p.add_argument("--list", action="store_true", help="list the scenarios and exit")
    p.add_argument("--all", action="store_true", help="run every scenario")
    p.add_argument("--rounds", type=int, default=1, help="times to repeat each scenario")
    p.add_argument("--prom", default="http://localhost:9090", help="Prometheus base URL")
    p.add_argument("--loop-port", default="FastEthernet0/5", dest="loop_port",
                   help="the switch port to shut for the link-down test: one end of the "
                        "looped pair, named exactly as 'show ip interface brief' shows it")
    p.add_argument("--window", type=float, default=180, help="seconds to wait for the alert")
    p.add_argument("--poll", type=float, default=1.0)
    p.add_argument("--grace", type=float, default=20)
    p.add_argument("--clean-timeout", type=float, default=240, dest="clean_timeout")
    p.add_argument("--resolve-timeout", type=float, default=180, dest="resolve_timeout")
    p.add_argument("--out", default=str(PROJECT / "results"))
    return p.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)

    for s in SCENARIOS:
        s.inject = [ln.replace("<LOOP-A>", args.loop_port) for ln in s.inject]
        s.revert = [ln.replace("<LOOP-A>", args.loop_port) for ln in s.revert]

    if args.list:
        for s in SCENARIOS:
            print(f"{s.name:<14} {s.what}")
            if s.note:
                print(f"{'':<14} note: {s.note}")
        return 0

    chosen = list(SCENARIOS) if (args.all or not args.scenarios) else []
    for n in args.scenarios:
        if n not in BY_NAME:
            print(f"unknown scenario {n!r}. Use --list to see them.", file=sys.stderr)
            return 2
        chosen.append(BY_NAME[n])

    prom = Prom(args.prom)
    if not prom.ready():
        print(f"Cannot reach Prometheus at {args.prom}.", file=sys.stderr)
        print("Is the Docker lab running? 'docker compose up -d'", file=sys.stderr)
        return 2

    checks = ["'ping 192.168.10.2' answers.",
              "You are at the switch console prompt and can type commands."]
    if any(s.mechanism == "active probe" for s in chosen):
        checks += ["The collector is running on the laptop with config.switch.yml.",
                   "Prometheus Status > Targets shows netwatch_switch UP.",
                   "'transport input none' has been set once on line vty 0 15."]
    if any(s.mechanism == "SNMP poll" for s in chosen):
        checks += ["The SNMP exporter is running (docker compose -f docker-compose.yml "
                   "-f docker-compose.snmp.yml up -d).",
                   "Prometheus Status > Targets shows snmp_switch UP.",
                   f"The two looped ports are cabled together and both show 'up/up', and "
                   f"{args.loop_port} is the one this script will shut."]
    print("Before you start, check all of these:")
    for i, c in enumerate(checks, 1):
        print(f"  {i}. {c}")
    try:
        input(f"\nPress Enter when all {len(checks)} are true (Ctrl+C to stop). ")
    except (EOFError, KeyboardInterrupt):
        return 1

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    csv_path = out / f"switch-timing-{stamp}.csv"

    plan = [(sc, r) for r in range(1, args.rounds + 1) for sc in chosen]
    rows: list = []
    try:
        for sc, rnd in plan:
            rows.append(run_once(prom, sc, rnd, args))
    except KeyboardInterrupt:
        print("\n\nStopped. Check the switch is back to normal:")
        print("  show ip http server status   |   show interface vlan 1   |   show line vty 0")
    finally:
        if rows:
            with csv_path.open("w", newline="", encoding="utf-8") as fh:
                w = csv.DictWriter(fh, fieldnames=FIELDS)
                w.writeheader()
                w.writerows(rows)
            table = summarise(rows)
            (out / f"switch-timing-{stamp}-summary.md").write_text(table + "\n", encoding="utf-8")
            print("\n" + table + f"\n\nRaw data: {csv_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
