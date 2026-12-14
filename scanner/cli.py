"""Command-line interface for the Python network scanner."""

import argparse
from datetime import datetime, timezone
import sys
import time

from . import __version__
from .discovery import discover_hosts
from .models import ScanReport
from .output import export_csv, export_json, format_report_text
from .port_scanner import scan_host_ports
from .targets import parse_ports, parse_targets


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netscan",
        description="Fast, zero-dependency Python network & port scanner.",
    )
    parser.add_argument(
        "target",
        help="Target IP, CIDR (192.168.1.0/24), range (192.168.1.1-50), hostname, or comma-separated list.",
    )
    parser.add_argument(
        "-p",
        "--ports",
        default="top",
        help="Ports to scan: 'top', 'all', single (80), list (22,80,443), or range (1-1024). Default: top.",
    )
    parser.add_argument(
        "--discover-only",
        action="store_true",
        help="Only perform host discovery (skip port scanning).",
    )
    parser.add_argument(
        "--skip-discovery",
        action="store_true",
        help="Treat all target hosts as up and scan ports directly (like nmap -Pn).",
    )
    parser.add_argument(
        "--no-tcp-fallback",
        action="store_true",
        help="Disable TCP probe fallback during host discovery.",
    )
    parser.add_argument(
        "--no-dns",
        action="store_true",
        help="Skip reverse DNS lookups.",
    )
    parser.add_argument(
        "--banner",
        action="store_true",
        help="Attempt to grab service banners from open ports.",
    )
    parser.add_argument(
        "-t",
        "--timeout",
        type=float,
        default=1.0,
        help="Socket/ping timeout in seconds (default: 1.0).",
    )
    parser.add_argument(
        "-w",
        "--workers",
        type=int,
        default=100,
        help="Max concurrent worker threads (default: 100).",
    )
    parser.add_argument(
        "--show-down",
        action="store_true",
        help="Include unreachable hosts in terminal output.",
    )
    parser.add_argument(
        "--json",
        dest="json_path",
        metavar="FILE",
        help="Export scan results to a JSON file.",
    )
    parser.add_argument(
        "--csv",
        dest="csv_path",
        metavar="FILE",
        help="Export scan results to a CSV file.",
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def run_scan(args: argparse.Namespace) -> ScanReport:
    """Execute host discovery and port scanning based on parsed CLI arguments."""
    ips = parse_targets(args.target)
    ports = [] if args.discover_only else parse_ports(args.ports)

    started_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    start_time = time.perf_counter()

    hosts = discover_hosts(
        ips=ips,
        timeout_s=args.timeout,
        workers=args.workers,
        tcp_fallback=not args.no_tcp_fallback,
        resolve_dns=not args.no_dns,
        skip_discovery=args.skip_discovery,
    )

    if not args.discover_only:
        for host in hosts:
            if host.is_up:
                host.open_ports = scan_host_ports(
                    ip=host.ip,
                    ports=ports,
                    timeout_s=args.timeout,
                    workers=args.workers,
                    grab_banner=args.banner,
                )

    duration = time.perf_counter() - start_time
    hosts_up = sum(1 for h in hosts if h.is_up)
    return ScanReport(
        target_spec=args.target,
        started_at=started_at,
        duration_seconds=duration,
        hosts_scanned=len(hosts),
        hosts_up=hosts_up,
        hosts=hosts,
    )


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.timeout <= 0:
        parser.error("--timeout must be greater than 0")
    if args.workers < 1:
        parser.error("--workers must be at least 1")

    try:
        report = run_scan(args)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\nScan aborted by user.", file=sys.stderr)
        return 130

    print(format_report_text(report, show_down=args.show_down))

    if args.json_path:
        saved = export_json(report, args.json_path)
        print(f"\nJSON report saved to {saved}")
    if args.csv_path:
        saved = export_csv(report, args.csv_path)
        print(f"CSV report saved to {saved}")

    return 0
