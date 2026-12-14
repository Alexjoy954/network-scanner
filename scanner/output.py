"""Formatting and export utilities for scan reports."""

import csv
import json
from pathlib import Path

from .models import ScanReport


def format_report_text(report: ScanReport, show_down: bool = False) -> str:
    """Format a ScanReport into a human-readable terminal table."""
    lines: list[str] = [
        f"Scan Report for {report.target_spec}",
        f"Started: {report.started_at} | Duration: {report.duration_seconds:.2f}s | "
        f"Hosts Up: {report.hosts_up}/{report.hosts_scanned}",
        "-" * 72,
    ]

    displayed = 0
    for host in report.hosts:
        if not host.is_up and not show_down:
            continue
        displayed += 1
        status = "UP" if host.is_up else "DOWN"
        header_parts = [f"{host.ip:<15}", f"[{status}]"]
        if host.hostname:
            header_parts.append(f"({host.hostname})")
        if host.mac:
            header_parts.append(f"MAC={host.mac}")
        if host.latency_ms is not None:
            header_parts.append(f"rtt={host.latency_ms:.1f}ms")
        if host.discovery_method:
            header_parts.append(f"via {host.discovery_method}")
        lines.append(" ".join(header_parts))

        if host.open_ports:
            lines.append("  PORT      STATE  SERVICE       BANNER")
            for port in host.open_ports:
                port_label = f"{port.port}/tcp"
                lines.append(
                    f"  {port_label:<9} {port.state:<6} {port.service:<13} {port.banner}"
                )
        elif host.is_up:
            lines.append("  No open TCP ports found in scanned range.")

    if displayed == 0:
        lines.append("No live hosts discovered.")

    return "\n".join(lines)


def export_json(report: ScanReport, path: str | Path) -> Path:
    """Write the scan report to a JSON file."""
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
    return out_path


def export_csv(report: ScanReport, path: str | Path) -> Path:
    """Write the scan report to a flattened CSV file."""
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "ip",
        "hostname",
        "mac",
        "is_up",
        "discovery_method",
        "host_latency_ms",
        "port",
        "state",
        "service",
        "port_latency_ms",
        "banner",
    ]
    with out_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for host in report.hosts:
            if not host.open_ports:
                writer.writerow(
                    {
                        "ip": host.ip,
                        "hostname": host.hostname,
                        "mac": host.mac,
                        "is_up": host.is_up,
                        "discovery_method": host.discovery_method,
                        "host_latency_ms": host.latency_ms,
                        "port": "",
                        "state": "",
                        "service": "",
                        "port_latency_ms": "",
                        "banner": "",
                    }
                )
            else:
                for port in host.open_ports:
                    writer.writerow(
                        {
                            "ip": host.ip,
                            "hostname": host.hostname,
                            "mac": host.mac,
                            "is_up": host.is_up,
                            "discovery_method": host.discovery_method,
                            "host_latency_ms": host.latency_ms,
                            "port": port.port,
                            "state": port.state,
                            "service": port.service,
                            "port_latency_ms": port.latency_ms,
                            "banner": port.banner,
                        }
                    )
    return out_path
