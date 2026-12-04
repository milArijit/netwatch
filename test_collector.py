"""Tests for the NetWatch collector. Run from the project folder:

    python -m unittest discover -s tests -v

They start small servers on 127.0.0.1 only; nothing leaves your computer.
"""

import asyncio
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "collector"))

import collector as nw  # noqa: E402


async def _serve(handler):
    server = await asyncio.start_server(handler, "127.0.0.1", 0)
    return server, server.sockets[0].getsockname()[1]


async def _http_200(reader, writer):
    await reader.readline()
    writer.write(b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok")
    await writer.drain()
    writer.close()


async def _http_500(reader, writer):
    await reader.readline()
    writer.write(b"HTTP/1.0 500 Internal Server Error\r\n\r\n")
    await writer.drain()
    writer.close()


async def _hang(reader, writer):
    await asyncio.sleep(30)  # accepts the connection, never answers


async def _silent(reader, writer):
    writer.close()


class ParsingTests(unittest.TestCase):
    def test_ports(self):
        self.assertEqual(nw.parse_ports("22, 80,100-102"), [22, 80, 100, 101, 102])
        self.assertEqual(nw.parse_ports([80, "443"]), [80, 443])
        self.assertEqual(nw.parse_ports(8080), [8080])

    def test_bad_ports(self):
        for bad in ("abc", "0", "70000", "10-5"):
            with self.assertRaises(nw.ConfigError):
                nw.parse_ports(bad)


class SafetyGuardTests(unittest.TestCase):
    def test_lab_addresses(self):
        for ip in ("127.0.0.1", "10.1.2.3", "172.20.0.5", "192.168.1.9", "::1", "fe80::1%eth0"):
            self.assertTrue(nw.is_lab_address(ip), ip)

    def test_public_addresses_refused(self):
        for ip in ("8.8.8.8", "1.1.1.1", "93.184.216.34"):
            self.assertFalse(nw.is_lab_address(ip), ip)
            with self.assertRaises(nw.ConfigError):
                nw.check_lab_only(ip)

    def test_config_with_public_target_is_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "c.yml"
            p.write_text("targets:\n  - name: bad\n    host: 8.8.8.8\n    services: []\n")
            with self.assertRaises(nw.ConfigError):
                nw.load_config(p)

    def test_config_allowed_ports_include_service_ports(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "c.yml"
            p.write_text(
                "targets:\n  - name: a\n    host: 127.0.0.1\n"
                "    services:\n      - {name: s, port: 8000}\n    allowed_ports: [9000]\n"
            )
            t = nw.load_config(p).targets[0]
            self.assertEqual(t.allowed_ports, {8000, 9000})


class CheckTests(unittest.IsolatedAsyncioTestCase):
    async def test_tcp_up_and_down(self):
        server, port = await _serve(_silent)
        try:
            ok, secs, _ = await nw.check_tcp("127.0.0.1", port, 1.0)
            self.assertTrue(ok)
            self.assertIsNotNone(secs)
            self.assertLess(secs, 1.0)
        finally:
            server.close()
            await server.wait_closed()
        ok, secs, _ = await nw.check_tcp("127.0.0.1", port, 1.0)  # now closed
        self.assertFalse(ok)
        self.assertIsNone(secs)

    async def test_http_200_is_up(self):
        server, port = await _serve(_http_200)
        try:
            ok, secs, detail = await nw.check_http("127.0.0.1", port, "/", 1.0)
        finally:
            server.close()
            await server.wait_closed()
        self.assertTrue(ok)
        self.assertEqual(detail, "HTTP 200")
        self.assertIsNotNone(secs)

    async def test_http_500_is_down(self):
        server, port = await _serve(_http_500)
        try:
            ok, secs, detail = await nw.check_http("127.0.0.1", port, "/", 1.0)
        finally:
            server.close()
            await server.wait_closed()
        self.assertFalse(ok)
        self.assertIsNone(secs)
        self.assertEqual(detail, "HTTP 500")

    async def test_hung_http_service_times_out(self):
        server, port = await _serve(_hang)
        try:
            ok, _, detail = await nw.check_http("127.0.0.1", port, "/", 0.3)
        finally:
            server.close()
        self.assertFalse(ok)
        self.assertEqual(detail, "timeout")

    async def test_scan_and_unexpected_port(self):
        good, good_port = await _serve(_http_200)
        rogue, rogue_port = await _serve(_silent)
        try:
            target = nw.Target(
                name="t", host="127.0.0.1",
                services=[nw.Service("http", good_port, "http")],
                allowed_ports={good_port},
                scan_ports=sorted({good_port, rogue_port, 1}),
            )
            settings = nw.Settings(timeout=0.5, concurrency=50, targets=[target])
            result = await nw.check_target(target, settings)
        finally:
            for s in (good, rogue):
                s.close()
        self.assertTrue(result.services[0].up)
        self.assertIn(good_port, result.open_ports)
        self.assertIn(rogue_port, result.open_ports)
        self.assertEqual(result.unexpected_ports, [rogue_port])


class MetricsTests(unittest.TestCase):
    def test_metric_families(self):
        snap = nw.Snapshot()
        snap.results = [
            nw.TargetResult(
                "web", "web",
                services=[nw.ServiceResult("http", 80, "http", True, 0.012),
                          nw.ServiceResult("api", 81, "tcp", False, None, "timeout")],
                open_ports=[80, 8081], unexpected_ports=[8081], scan_seconds=0.4, finished_at=1.0,
            ),
            nw.TargetResult("bad", "8.8.8.8", error="refused"),
        ]
        fams = {f.name: f for f in nw.NetWatchCollector(snap).collect()}
        up = {s.labels["service"]: s.value for s in fams["netwatch_service_up"].samples}
        self.assertEqual(up, {"http": 1.0, "api": 0.0})
        # response time only exists for the service that is up
        self.assertEqual(len(fams["netwatch_service_response_seconds"].samples), 1)
        self.assertEqual([s.labels["port"] for s in fams["netwatch_unexpected_open_port"].samples], ["8081"])
        self.assertEqual(fams["netwatch_unexpected_open_ports"].samples[0].value, 1.0)
        refused = {s.labels["target"]: s.value for s in fams["netwatch_target_refused"].samples}
        self.assertEqual(refused, {"web": 0.0, "bad": 1.0})


if __name__ == "__main__":
    unittest.main()
