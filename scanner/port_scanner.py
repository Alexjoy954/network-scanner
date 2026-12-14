"""Concurrent TCP port scanner with service lookup and banner grabbing."""

from concurrent.futures import ThreadPoolExecutor, as_completed
import socket
import time

from .models import PortResult

COMMON_SERVICES: dict[int, str] = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "domain",
    80: "http",
    110: "pop3",
    111: "rpcbind",
    135: "msrpc",
    139: "netbios-ssn",
    143: "imap",
    443: "https",
    445: "microsoft-ds",
    465: "smtps",
    587: "submission",
    993: "imaps",
    995: "pop3s",
    1433: "mssql",
    1521: "oracle",
    3306: "mysql",
    3389: "rdp",
    5432: "postgresql",
    5900: "vnc",
    6379: "redis",
    8000: "http-alt",
    8080: "http-proxy",
    8443: "https-alt",
    8888: "http-alt",
    9000: "cslistener",
    27017: "mongodb",
}

HTTP_PROBE_PORTS: set[int] = {80, 8000, 8080, 8888, 9000}


def lookup_service(port: int) -> str:
    """Resolve a TCP port number to a service name."""
    if port in COMMON_SERVICES:
        return COMMON_SERVICES[port]
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


def _clean_banner(raw: bytes, max_len: int = 120) -> str:
    text = raw.decode("utf-8", errors="replace")
    first_line = next((line.strip() for line in text.splitlines() if line.strip()), "")
    cleaned = "".join(ch if 32 <= ord(ch) < 127 else " " for ch in first_line).strip()
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


def _grab_banner(sock: socket.socket, port: int) -> str:
    sock.settimeout(0.6)
    try:
        data = sock.recv(512)
        if data:
            return _clean_banner(data)
    except OSError:
        pass

    if port in HTTP_PROBE_PORTS:
        try:
            sock.sendall(b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n")
            data = sock.recv(512)
            if data:
                return _clean_banner(data)
        except OSError:
            pass
    return ""


def scan_port(
    ip: str,
    port: int,
    timeout_s: float = 1.0,
    grab_banner: bool = False,
) -> PortResult | None:
    """Scan a single TCP port. Returns PortResult if open, else None."""
    start = time.perf_counter()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout_s)
        try:
            result = sock.connect_ex((ip, port))
        except OSError:
            return None

        if result != 0:
            return None

        latency_ms = round((time.perf_counter() - start) * 1000, 2)
        banner = _grab_banner(sock, port) if grab_banner else ""
        return PortResult(
            port=port,
            state="open",
            service=lookup_service(port),
            banner=banner,
            latency_ms=latency_ms,
        )


def scan_host_ports(
    ip: str,
    ports: list[int],
    timeout_s: float = 1.0,
    workers: int = 100,
    grab_banner: bool = False,
) -> list[PortResult]:
    """Scan all specified TCP ports on a single host concurrently."""
    if not ports:
        return []

    open_ports: list[PortResult] = []
    max_workers = max(1, min(workers, len(ports)))
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {
            executor.submit(scan_port, ip, port, timeout_s, grab_banner): port
            for port in ports
        }
        for future in as_completed(futures):
            res = future.result()
            if res is not None:
                open_ports.append(res)

    open_ports.sort(key=lambda p: p.port)
    return open_ports
