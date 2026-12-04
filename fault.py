#!/usr/bin/env python3
"""Inject controlled faults into the NetWatch Docker lab, and undo them.

Run from the project folder (where docker-compose.yml is), with the lab running:

    python tools/fault.py stop web          # outage: web stops
    python tools/fault.py start web         # recovery
    python tools/fault.py open-port 8081    # rogue listener on the web container
    python tools/fault.py open-port 8081 db # ...or on ssh / db
    python tools/fault.py close-port 8081 [web|ssh|db]
    python tools/fault.py slow 400          # add 400 ms network delay to web (default 400)
    python tools/fault.py fast              # remove the delay
    python tools/fault.py hang web          # service accepts nothing, replies never (pause)
    python tools/fault.py unhang web
    python tools/fault.py reset             # undo everything

It only talks to containers in this project's compose file, so it cannot affect
anything else on your computer.

For many repeated, timed runs use tools/fault_suite.py, which calls this tool.
Note: the HTTP check pays the delay twice (handshake reply and response), so a 400 ms
delay shows as about 0.8 s. Above about 500 ms of delay the check outlasts its 1 s timeout, so the
service should read DOWN instead of slow (not yet confirmed in the lab).
"""
import subprocess
import sys

SERVICES = ("web", "ssh", "db")
COMPOSE = ["docker", "compose"]


def run(*args, check=True):
    cmd = COMPOSE + list(args)
    print("$", " ".join(cmd))
    r = subprocess.run(cmd)
    if check and r.returncode != 0:
        sys.exit(f"command failed (exit {r.returncode})")
    return r.returncode


def service(name):
    if name not in SERVICES:
        sys.exit(f"unknown service '{name}'. Choose from: {', '.join(SERVICES)}")
    return name


def main(argv):
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    cmd, rest = argv[0], argv[1:]

    if cmd == "stop":
        run("stop", service(rest[0]))
    elif cmd == "start":
        run("start", service(rest[0]))
    elif cmd == "hang":
        run("pause", service(rest[0]))
    elif cmd == "unhang":
        run("unpause", service(rest[0]))
    elif cmd == "open-port":
        port = int(rest[0])
        if not 1 <= port <= 65535:
            sys.exit("port must be 1-65535")
        # busybox nc listener inside the chosen container (default web), in the background
        target = service(rest[1]) if len(rest) > 1 else "web"
        run("exec", "-d", target, "nc", "-ll", "-p", str(port), "-e", "/bin/true")
    elif cmd == "close-port":
        port = int(rest[0])
        target = service(rest[1]) if len(rest) > 1 else "web"
        # [n]c stops the pattern from matching the shell running this very command
        run("exec", target, "sh", "-c", f"pkill -f '[n]c -ll -p {port}' || true", check=False)
    elif cmd == "slow":
        ms = int(rest[0]) if rest else 400
        run("exec", "web", "tc", "qdisc", "replace", "dev", "eth0", "root", "netem", "delay", f"{ms}ms")
    elif cmd == "fast":
        run("exec", "web", "tc", "qdisc", "del", "dev", "eth0", "root", check=False)
    elif cmd == "reset":
        run("unpause", "web", "ssh", "db", check=False)
        run("start", "web", "ssh", "db")
        for svc in SERVICES:
            run("exec", svc, "sh", "-c", "pkill -x nc || true", check=False)
        run("exec", "web", "tc", "qdisc", "del", "dev", "eth0", "root", check=False)
    else:
        sys.exit(f"unknown command '{cmd}'. Run with --help.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (IndexError, ValueError):
        sys.exit("missing or invalid argument. Run with --help.")
