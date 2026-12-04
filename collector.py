#!/usr/bin/env python3

from __future__ import annotations

import argparse
import asyncio
import contextlib
import ipaddress
import logging
import socket
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

import yaml
from prometheus_client import REGISTRY, start_http_server
from prometheus_client.core import GaugeMetricFamily

LOG = logging.getLogger("netwatch")

DEFAULT_SCAN_PORTS = "1-1024,2222,3306,5432,6379,8000-8100,8443,9000-9100"


# Config

class ConfigError(Exception):
    """Raised for a bad config file or an unsafe target."""


def parse_ports(spec) -> list[int]:
    """Turn '1-1024,2222,8080' (or a list of ints/strings) into a sorted port list."""
    if isinstance(spec, int):
        parts = [str(spec)]
    elif isinstance(spec, str):
        parts = [p.strip() for p in spec.split(",") if p.strip()]
    else:
        parts = [str(p).strip() for p in spec]
    ports: set[int] = set()
    for part in parts:
        try:
            if "-" in part:
                lo_s, hi_s = part.split("-", 1)
                lo, hi = int(lo_s), int(hi_s)
                if lo > hi:
                    raise ValueError
                ports.update(range(lo, hi + 1))
            else:
                ports.add(int(part))
        except ValueError:
            raise ConfigError(f"bad port or range: {part!r}") from None
    for p in ports:
        if not 1 <= p <= 65535:
            raise ConfigError(f"port out of range: {p}")
    return sorted(ports)


def resolve_addresses(host: str) -> list[str]:
    """Resolve a host name or literal IP to a list of IP strings.

    Returns an empty list when the name does not resolve. In the Docker lab that is
    exactly what happens while a container is stopped, so it must not be an error:
    a service that cannot be resolved is simply DOWN."""
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return []
    return sorted({info[4][0] for info in infos})


def is_lab_address(ip_text: str) -> bool:
    """True for private, loopback and link-local addresses only."""
    ip = ipaddress.ip_address(ip_text.split("%", 1)[0])
    return ip.is_private or ip.is_loopback or ip.is_link_local


def check_lab_only(host: str) -> list[str]:
    """Refuse to touch a host unless every address it resolves to is a lab address.

    Returns the addresses. An empty list means the name does not resolve at all, so
    there is nothing to connect to and nothing to refuse."""
    addrs = resolve_addresses(host)
    public = [a for a in addrs if not is_lab_address(a)]
    if public:
        raise ConfigError(
            f"refusing target {host!r}: resolves to non-lab address(es) {', '.join(public)}. "
            "NetWatch only scans private/loopback addresses (your own lab)."
        )
    return addrs


@dataclass
class Service:
    name: str
    port: int
    kind: str = "tcp"  # tcp or http
    path: str = "/"


@dataclass
class Target:
    name: str
    host: str
    services: list[Service]
    allowed_ports: set[int]
    scan_ports: list[int]


@dataclass
class Settings:
    listen_port: int = 9101
    scan_interval: float = 15.0
    timeout: float = 1.0
    concurrency: int = 200
    targets: list[Target] = field(default_factory=list)


def load_config(path: Path) -> Settings:
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as exc:
        raise ConfigError(f"cannot read config {path}: {exc}") from None

    settings = Settings(
        listen_port=int(raw.get("listen_port", 9101)),
        scan_interval=float(raw.get("scan_interval_seconds", 15)),
        timeout=float(raw.get("connect_timeout_seconds", 1.0)),
        concurrency=int(raw.get("scan_concurrency", 200)),
    )
    if settings.scan_interval <= 0 or settings.timeout <= 0 or settings.concurrency <= 0:
        raise ConfigError("scan_interval_seconds, connect_timeout_seconds and scan_concurrency must be positive")

    names: set[str] = set()
    for t in raw.get("targets") or []:
        try:
            name, host = str(t["name"]), str(t["host"])
        except KeyError as exc:
            raise ConfigError(f"target is missing {exc}") from None
        if name in names:
            raise ConfigError(f"duplicate target name {name!r}")
        names.add(name)

        services = []
        for s in t.get("services") or []:
            kind = str(s.get("kind", "tcp")).lower()
            if kind not in ("tcp", "http"):
                raise ConfigError(f"{name}: service kind must be tcp or http, got {kind!r}")
            services.append(Service(str(s["name"]), int(s["port"]), kind, str(s.get("path", "/"))))

        service_ports = {s.port for s in services}
        allowed = set(parse_ports(t["allowed_ports"])) if "allowed_ports" in t else set(service_ports)
        allowed |= service_ports  # a monitored service port is never "unexpected"
        scan_ports = parse_ports(t.get("scan_ports", DEFAULT_SCAN_PORTS))

        if not check_lab_only(host):  # a public address fails fast at startup
            LOG.warning("%s does not resolve yet; it will be reported DOWN until it does", host)
        settings.targets.append(Target(name, host, services, allowed, scan_ports))

    if not settings.targets:
        raise ConfigError("config has no targets")
    return settings


# Checks

@dataclass
class ServiceResult:
    name: str
    port: int
    kind: str
    up: bool
    seconds: float | None  # None when the service is down
    detail: str = ""


@dataclass
class TargetResult:
    name: str
    host: str
    services: list[ServiceResult] = field(default_factory=list)
    open_ports: list[int] = field(default_factory=list)
    unexpected_ports: list[int] = field(default_factory=list)
    scan_seconds: float = 0.0
    finished_at: float = 0.0
    error: str = ""


async def _close(writer: asyncio.StreamWriter) -> None:
    writer.close()
    with contextlib.suppress(Exception):
        await asyncio.wait_for(writer.wait_closed(), timeout=1)


async def check_tcp(host: str, port: int, timeout: float) -> tuple[bool, float | None, str]:
    start = time.perf_counter()
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
    except asyncio.TimeoutError:
        return False, None, "timeout"
    except OSError as exc:
        return False, None, exc.strerror or type(exc).__name__
    elapsed = time.perf_counter() - start
    await _close(writer)
    return True, elapsed, "connected"


async def check_http(host: str, port: int, path: str, timeout: float) -> tuple[bool, float | None, str]:
    """Up means a 2xx or 3xx status line arrived before the timeout."""
    start = time.perf_counter()

    async def _run() -> tuple[bool, str]:
        reader, writer = await asyncio.open_connection(host, port)
        try:
            request = (
                f"GET {path} HTTP/1.0\r\nHost: {host}\r\n"
                "User-Agent: netwatch\r\nConnection: close\r\n\r\n"
            )
            writer.write(request.encode("ascii"))
            await writer.drain()
            line = await reader.readline()
        finally:
            await _close(writer)
        parts = line.decode("latin-1", "replace").split()
        if len(parts) >= 2 and parts[0].startswith("HTTP/") and parts[1].isdigit():
            status = int(parts[1])
            return 200 <= status < 400, f"HTTP {status}"
        return False, "no valid HTTP status line"

    try:
        ok, detail = await asyncio.wait_for(_run(), timeout)
    except asyncio.TimeoutError:
        return False, None, "timeout"
    except OSError as exc:
        return False, None, exc.strerror or type(exc).__name__
    elapsed = time.perf_counter() - start
    return ok, (elapsed if ok else None), detail


async def check_service(host: str, svc: Service, timeout: float) -> ServiceResult:
    if svc.kind == "http":
        ok, seconds, detail = await check_http(host, svc.port, svc.path, timeout)
    else:
        ok, seconds, detail = await check_tcp(host, svc.port, timeout)
    return ServiceResult(svc.name, svc.port, svc.kind, ok, seconds, detail)


async def port_is_open(host: str, port: int, timeout: float, sem: asyncio.Semaphore) -> bool:
    async with sem:
        try:
            _, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
        except (asyncio.TimeoutError, OSError):
            return False
        await _close(writer)
        return True


async def scan_ports(host: str, ports: list[int], timeout: float, concurrency: int) -> list[int]:
    """Asynchronous TCP connect scan. Returns the sorted list of open ports."""
    sem = asyncio.Semaphore(concurrency)
    results = await asyncio.gather(*(port_is_open(host, p, timeout, sem) for p in ports))
    return [p for p, is_open in zip(ports, results) if is_open]


async def check_target(target: Target, settings: Settings) -> TargetResult:
    result = TargetResult(target.name, target.host)
    try:
        # Re-check every cycle: DNS can change. Runs in a thread so a slow lookup
        # does not freeze the other targets.
        addrs = await asyncio.get_running_loop().run_in_executor(None, check_lab_only, target.host)
    except ConfigError as exc:
        result.error = str(exc)
        result.finished_at = time.time()
        LOG.error("%s", exc)
        return result

    if not addrs:
        # The name does not resolve (in the lab: the container is stopped). Every service
        # is DOWN, and there is nothing to port-scan.
        result.services = [
            ServiceResult(s.name, s.port, s.kind, False, None, "host does not resolve")
            for s in target.services
        ]
        result.finished_at = time.time()
        return result

    started = time.perf_counter()
    service_task = asyncio.gather(*(check_service(target.host, s, settings.timeout) for s in target.services))
    scan_task = scan_ports(target.host, target.scan_ports, settings.timeout, settings.concurrency)
    result.services, result.open_ports = await asyncio.gather(service_task, scan_task)
    result.services = list(result.services)
    result.unexpected_ports = [p for p in result.open_ports if p not in target.allowed_ports]
    result.scan_seconds = time.perf_counter() - started
    result.finished_at = time.time()
    return result


async def run_cycle(settings: Settings) -> list[TargetResult]:
    return list(await asyncio.gather(*(check_target(t, settings) for t in settings.targets)))


# --------------------------------------------------------------------------- #
# Prometheus exposition
# --------------------------------------------------------------------------- #

class Snapshot:
    """Latest results, replaced as a whole after every cycle."""

    def __init__(self) -> None:
        self.results: list[TargetResult] = []


class NetWatchCollector:
    """Builds the metric families fresh on every scrape, so a closed port or a
    recovered service disappears from /metrics instead of lingering as stale data."""

    def __init__(self, snapshot: Snapshot) -> None:
        self.snapshot = snapshot

    def collect(self):
        up = GaugeMetricFamily("netwatch_service_up", "1 if the service answered its check, else 0",
                               labels=["target", "service", "port", "kind"])
        rt = GaugeMetricFamily("netwatch_service_response_seconds",
                               "Time for the service to answer its check (only while up)",
                               labels=["target", "service", "port", "kind"])
        open_p = GaugeMetricFamily("netwatch_open_port", "1 for every open TCP port found by the scan",
                                   labels=["target", "port"])
        bad_p = GaugeMetricFamily("netwatch_unexpected_open_port",
                                  "1 for every open port that is not on the target's allowed list",
                                  labels=["target", "port"])
        bad_n = GaugeMetricFamily("netwatch_unexpected_open_ports", "Number of unexpected open ports",
                                  labels=["target"])
        dur = GaugeMetricFamily("netwatch_scan_duration_seconds", "How long the last check cycle took",
                                labels=["target"])
        last = GaugeMetricFamily("netwatch_last_scan_timestamp_seconds", "Unix time the last cycle finished",
                                 labels=["target"])
        refused = GaugeMetricFamily("netwatch_target_refused",
                                    "1 if the target was refused because it is not a lab address",
                                    labels=["target"])

        for r in self.snapshot.results:
            refused.add_metric([r.name], 1 if r.error else 0)
            if r.error:
                continue
            for s in r.services:
                labels = [r.name, s.name, str(s.port), s.kind]
                up.add_metric(labels, 1 if s.up else 0)
                if s.up and s.seconds is not None:
                    rt.add_metric(labels, s.seconds)
            for p in r.open_ports:
                open_p.add_metric([r.name, str(p)], 1)
            for p in r.unexpected_ports:
                bad_p.add_metric([r.name, str(p)], 1)
            bad_n.add_metric([r.name], len(r.unexpected_ports))
            dur.add_metric([r.name], r.scan_seconds)
            last.add_metric([r.name], r.finished_at)

        yield from (up, rt, open_p, bad_p, bad_n, dur, last, refused)


# --------------------------------------------------------------------------- #
# Output and main loop
# --------------------------------------------------------------------------- #

def print_table(results: list[TargetResult]) -> None:
    for r in results:
        print(f"\nTarget: {r.name} ({r.host})")
        if r.error:
            print(f"  REFUSED: {r.error}")
            continue
        print("  Services:")
        for s in r.services:
            state = "UP  " if s.up else "DOWN"
            timing = f"{s.seconds * 1000:7.1f} ms" if s.seconds is not None else "      n/a"
            print(f"    {state} {s.name:<12} port {s.port:<5} {s.kind:<4} {timing}  {s.detail}")
        print(f"  Open ports found: {', '.join(map(str, r.open_ports)) or 'none'}")
        if r.unexpected_ports:
            print(f"  !! UNEXPECTED open ports: {', '.join(map(str, r.unexpected_ports))}")
        else:
            print("  No unexpected open ports.")
        print(f"  Cycle took {r.scan_seconds:.2f}s")


async def monitor_forever(settings: Settings, snapshot: Snapshot) -> None:
    while True:
        started = time.monotonic()
        try:
            snapshot.results = await run_cycle(settings)
            LOG.info("cycle done: %s", ", ".join(
                f"{r.name}: {len(r.open_ports)} open, {len(r.unexpected_ports)} unexpected"
                if not r.error else f"{r.name}: refused" for r in snapshot.results))
        except Exception:  # keep the loop alive whatever happens in one cycle
            LOG.exception("cycle failed")
        await asyncio.sleep(max(0.0, settings.scan_interval - (time.monotonic() - started)))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="NetWatch: lab service and open-port monitor")
    parser.add_argument("--config", default="config.yml", type=Path, help="path to config.yml")
    parser.add_argument("--once", action="store_true", help="run one cycle, print a table and exit")
    parser.add_argument("--verbose", "-v", action="store_true")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")

    try:
        settings = load_config(args.config)
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 2

    if args.once:
        print_table(asyncio.run(run_cycle(settings)))
        return 0

    snapshot = Snapshot()
    REGISTRY.register(NetWatchCollector(snapshot))
    start_http_server(settings.listen_port)
    LOG.info("metrics on http://0.0.0.0:%d/metrics, %d target(s), every %.0fs",
             settings.listen_port, len(settings.targets), settings.scan_interval)
    try:
        asyncio.run(monitor_forever(settings, snapshot))
    except KeyboardInterrupt:
        LOG.info("stopped")
    return 0


if __name__ == "__main__":
    sys.exit(main())