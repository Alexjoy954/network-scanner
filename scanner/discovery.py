"""Host discovery (ICMP ping, TCP probe fallback, reverse DNS, ARP table)."""

from concurrent.futures import ThreadPoolExecutor, as_completed
import platform
import re
import socket
import subprocess
import time

from .models import HostResult

TCP_DISCOVERY_PORTS: tuple[int, ...] = (80, 443, 22, 445, 3389)
_MAC_PATTERN = re.compile(r"([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})")
_IP_PATTERN = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


def ping_host(ip: str, timeout_s: float = 1.0) -> tuple[bool, float | None]:
    """Ping a host once using the OS ping utility. Returns (is_up, latency_ms)."""
    system = platform.system().lower()
    timeout_ms = max(100, int(timeout_s * 1000))

    if system == "windows":
        cmd = ["ping", "-n", "1", "-w", str(timeout_ms), ip]
    elif system == "darwin":
        cmd = ["ping", "-c", "1", "-W", str(timeout_ms), ip]
    else:
        wait_s = max(1, int(round(timeout_s)))
        cmd = ["ping", "-c", "1", "-W", str(wait_s), ip]

    start = time.perf_counter()
    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout_s + 2.0,
            check=False,
        )
        elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
        return proc.returncode == 0, elapsed_ms if proc.returncode == 0 else None
    except (subprocess.SubprocessError, OSError):
        return False, None


def tcp_probe_host(
    ip: str,
    ports: tuple[int, ...] = TCP_DISCOVERY_PORTS,
    timeout_s: float = 0.8,
) -> tuple[bool, float | None]:
    """Check if a host responds on common TCP ports (useful when ICMP is blocked)."""
    for port in ports:
        start = time.perf_counter()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout_s)
            try:
                if sock.connect_ex((ip, port)) == 0:
                    elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
                    return True, elapsed_ms
            except OSError:
                continue
    return False, None


def resolve_hostname(ip: str) -> str:
    """Perform reverse DNS lookup, returning empty string if unavailable."""
    try:
        hostname, _, _ = socket.gethostbyaddr(ip)
        return hostname
    except (socket.herror, socket.gaierror, OSError):
        return ""


def load_arp_table() -> dict[str, str]:
    """Read local ARP cache to map IPv4 addresses to MAC addresses."""
    mapping: dict[str, str] = {}
    try:
        proc = subprocess.run(
            ["arp", "-a"],
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
    except (subprocess.SubprocessError, OSError):
        return mapping

    for line in proc.stdout.splitlines():
        ip_match = _IP_PATTERN.search(line)
        mac_match = _MAC_PATTERN.search(line)
        if ip_match and mac_match:
            ip = ip_match.group(1)
            mac = mac_match.group(1).replace("-", ":").lower()
            if mac != "ff:ff:ff:ff:ff:ff":
                mapping[ip] = mac
    return mapping


def discover_hosts(
    ips: list[str],
    timeout_s: float = 1.0,
    workers: int = 64,
    tcp_fallback: bool = True,
    resolve_dns: bool = True,
    skip_discovery: bool = False,
) -> list[HostResult]:
    """Discover live hosts among target IPs."""
    arp_table = load_arp_table()

    if skip_discovery:
        results = [
            HostResult(
                ip=ip,
                hostname=resolve_hostname(ip) if resolve_dns else "",
                mac=arp_table.get(ip, ""),
                is_up=True,
                discovery_method="forced",
            )
            for ip in ips
        ]
        return results

    def _check_one(ip: str) -> HostResult:
        is_up, latency_ms = ping_host(ip, timeout_s=timeout_s)
        method = "icmp" if is_up else ""

        if not is_up and tcp_fallback:
            is_up, latency_ms = tcp_probe_host(ip, timeout_s=min(timeout_s, 0.8))
            if is_up:
                method = "tcp"

        hostname = resolve_hostname(ip) if (is_up and resolve_dns) else ""
        return HostResult(
            ip=ip,
            hostname=hostname,
            mac=arp_table.get(ip, ""),
            is_up=is_up,
            discovery_method=method,
            latency_ms=latency_ms,
        )

    results_by_ip: dict[str, HostResult] = {}
    max_workers = max(1, min(workers, len(ips)))
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {executor.submit(_check_one, ip): ip for ip in ips}
        for future in as_completed(futures):
            host = future.result()
            results_by_ip[host.ip] = host

    return [results_by_ip[ip] for ip in ips]
