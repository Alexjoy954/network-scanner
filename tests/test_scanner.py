"""Unit and integration tests for the Python network scanner."""

import csv
import json
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from scanner.cli import main
from scanner.models import HostResult, PortResult, ScanReport
from scanner.output import export_csv, export_json, format_report_text
from scanner.port_scanner import lookup_service, scan_host_ports
from scanner.targets import TOP_PORTS, parse_ports, parse_targets


class TargetParsingTests(unittest.TestCase):
    def test_single_ip_and_dedup(self) -> None:
        self.assertEqual(parse_targets("127.0.0.1, 127.0.0.1"), ["127.0.0.1"])

    def test_cidr_expansion(self) -> None:
        self.assertEqual(
            parse_targets("192.168.10.0/30"),
            ["192.168.10.1", "192.168.10.2"],
        )

    def test_shorthand_and_full_ip_range(self) -> None:
        self.assertEqual(
            parse_targets("10.0.0.5-7"),
            ["10.0.0.5", "10.0.0.6", "10.0.0.7"],
        )
        self.assertEqual(
            parse_targets("10.0.0.5-10.0.0.6"),
            ["10.0.0.5", "10.0.0.6"],
        )

    def test_invalid_target_raises(self) -> None:
        with self.assertRaises(ValueError):
            parse_targets("")


class PortParsingTests(unittest.TestCase):
    def test_top_ports(self) -> None:
        self.assertEqual(parse_ports("top"), sorted(TOP_PORTS))

    def test_mixed_ports(self) -> None:
        self.assertEqual(parse_ports("443,22,80-82"), [22, 80, 81, 82, 443])

    def test_out_of_bounds_raises(self) -> None:
        with self.assertRaises(ValueError):
            parse_ports("0")
        with self.assertRaises(ValueError):
            parse_ports("100-50")


class PortScannerIntegrationTests(unittest.TestCase):
    def test_scan_ports_with_banner_mocked_socket(self) -> None:
        open_port = 8080
        closed_port = 8081

        def _make_socket(*_args, **_kwargs) -> MagicMock:
            sock = MagicMock()
            sock.__enter__.return_value = sock
            sock.__exit__.return_value = False

            def _connect_ex(addr: tuple[str, int]) -> int:
                return 0 if addr[1] == open_port else 10061

            sock.connect_ex.side_effect = _connect_ex
            sock.recv.return_value = b"TestBanner/1.0\r\n"
            return sock

        with patch("scanner.port_scanner.socket.socket", side_effect=_make_socket):
            results = scan_host_ports(
                "127.0.0.1",
                [open_port, closed_port],
                timeout_s=0.5,
                workers=4,
                grab_banner=True,
            )

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].port, open_port)
        self.assertEqual(results[0].state, "open")
        self.assertEqual(results[0].service, "http-proxy")
        self.assertIn("TestBanner/1.0", results[0].banner)

    def test_lookup_service(self) -> None:
        self.assertEqual(lookup_service(22), "ssh")
        self.assertEqual(lookup_service(80), "http")


class OutputAndCliTests(unittest.TestCase):
    def test_json_and_csv_export(self) -> None:
        report = ScanReport(
            target_spec="127.0.0.1",
            started_at="2026-12-14T00:00:00+00:00",
            duration_seconds=0.123,
            hosts_scanned=1,
            hosts_up=1,
            hosts=[
                HostResult(
                    ip="127.0.0.1",
                    hostname="localhost",
                    is_up=True,
                    discovery_method="forced",
                    open_ports=[PortResult(port=80, state="open", service="http", banner="nginx")],
                )
            ],
        )

        text = format_report_text(report)
        self.assertIn("127.0.0.1", text)
        self.assertIn("80/tcp", text)

        with tempfile.TemporaryDirectory() as tmpdir:
            json_path = export_json(report, Path(tmpdir) / "out.json")
            csv_path = export_csv(report, Path(tmpdir) / "out.csv")

            loaded = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(loaded["hosts_up"], 1)
            self.assertEqual(loaded["hosts"][0]["open_ports"][0]["port"], 80)

            with csv_path.open("r", encoding="utf-8", newline="") as fh:
                rows = list(csv.DictReader(fh))
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["port"], "80")

    def test_cli_end_to_end(self) -> None:
        port = 2222

        def _make_socket(*_args, **_kwargs) -> MagicMock:
            sock = MagicMock()
            sock.__enter__.return_value = sock
            sock.__exit__.return_value = False
            sock.connect_ex.return_value = 0
            return sock

        with patch("scanner.port_scanner.socket.socket", side_effect=_make_socket):
            with tempfile.TemporaryDirectory() as tmpdir:
                json_out = Path(tmpdir) / "cli.json"
                exit_code = main(
                    ["127.0.0.1", "--skip-discovery", "--no-dns", "-p", str(port), "--json", str(json_out)]
                )
                self.assertEqual(exit_code, 0)
                data = json.loads(json_out.read_text(encoding="utf-8"))
                self.assertEqual(data["hosts"][0]["open_ports"][0]["port"], port)


if __name__ == "__main__":
    unittest.main()
