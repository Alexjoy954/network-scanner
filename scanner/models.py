"""Data models for network scan results."""

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class PortResult:
    """Represents the scan result for a single TCP port."""

    port: int
    state: str
    service: str = "unknown"
    banner: str = ""
    latency_ms: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class HostResult:
    """Represents discovery and port scan results for a single host."""

    ip: str
    hostname: str = ""
    mac: str = ""
    is_up: bool = False
    discovery_method: str = ""
    latency_ms: float | None = None
    open_ports: list[PortResult] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ip": self.ip,
            "hostname": self.hostname,
            "mac": self.mac,
            "is_up": self.is_up,
            "discovery_method": self.discovery_method,
            "latency_ms": self.latency_ms,
            "open_ports": [p.to_dict() for p in self.open_ports],
        }


@dataclass
class ScanReport:
    """Aggregated report for a network scan."""

    target_spec: str
    started_at: str
    duration_seconds: float
    hosts_scanned: int
    hosts_up: int
    hosts: list[HostResult] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_spec": self.target_spec,
            "started_at": self.started_at,
            "duration_seconds": round(self.duration_seconds, 3),
            "hosts_scanned": self.hosts_scanned,
            "hosts_up": self.hosts_up,
            "hosts": [h.to_dict() for h in self.hosts],
        }
