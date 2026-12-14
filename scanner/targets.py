"""Target IP/hostname and port specification parsers."""

import ipaddress
import socket

TOP_PORTS: tuple[int, ...] = (
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139,
    143, 443, 445, 465, 587, 993, 995, 1433, 1521, 3306,
    3389, 5432, 5900, 6379, 8000, 8080, 8443, 8888, 9000, 27017,
)


def _expand_ip_range(start_str: str, end_str: str) -> list[str]:
    start_ip = ipaddress.IPv4Address(start_str.strip())
    end_token = end_str.strip()

    if "." not in end_token:
        # Shorthand like 192.168.1.10-25
        octets = start_str.strip().split(".")
        if len(octets) != 4:
            raise ValueError(f"Invalid IP range start: {start_str}")
        end_octet = int(end_token)
        if not 0 <= end_octet <= 255:
            raise ValueError(f"Invalid last octet in IP range: {end_token}")
        octets[3] = str(end_octet)
        end_ip = ipaddress.IPv4Address(".".join(octets))
    else:
        end_ip = ipaddress.IPv4Address(end_token)

    if int(end_ip) < int(start_ip):
        raise ValueError(f"IP range end {end_ip} is before start {start_ip}")

    return [str(ipaddress.IPv4Address(addr)) for addr in range(int(start_ip), int(end_ip) + 1)]


def parse_targets(target_spec: str) -> list[str]:
    """Parse comma-separated IPs, CIDRs, IP ranges, or hostnames into unique IP strings."""
    if not target_spec or not target_spec.strip():
        raise ValueError("Target specification cannot be empty.")

    resolved: list[str] = []
    seen: set[str] = set()

    for raw_token in target_spec.split(","):
        token = raw_token.strip()
        if not token:
            continue

        candidates: list[str]
        if "/" in token:
            network = ipaddress.ip_network(token, strict=False)
            if network.num_addresses == 1:
                candidates = [str(network.network_address)]
            else:
                candidates = [str(host) for host in network.hosts()]
        elif "-" in token and _looks_like_ip_range(token):
            start_str, end_str = token.split("-", 1)
            candidates = _expand_ip_range(start_str, end_str)
        else:
            try:
                ip = ipaddress.ip_address(token)
                candidates = [str(ip)]
            except ValueError:
                try:
                    candidates = [socket.gethostbyname(token)]
                except socket.gaierror as exc:
                    raise ValueError(f"Could not resolve target '{token}': {exc}") from exc

        for ip_str in candidates:
            if ip_str not in seen:
                seen.add(ip_str)
                resolved.append(ip_str)

    if not resolved:
        raise ValueError(f"No valid targets found in '{target_spec}'.")
    return resolved


def _looks_like_ip_range(token: str) -> bool:
    parts = token.split("-", 1)
    if len(parts) != 2:
        return False
    try:
        ipaddress.IPv4Address(parts[0].strip())
        return True
    except ValueError:
        return False


def parse_ports(port_spec: str) -> list[int]:
    """Parse a port specification ('top', 'all', '80', '22,80,443', '1-1024') into sorted unique ports."""
    if not port_spec or not port_spec.strip():
        raise ValueError("Port specification cannot be empty.")

    spec = port_spec.strip().lower()
    if spec == "top":
        return sorted(TOP_PORTS)
    if spec == "all":
        return list(range(1, 65536))

    ports: set[int] = set()
    for raw_part in spec.split(","):
        part = raw_part.strip()
        if not part:
            continue
        if "-" in part:
            start_s, end_s = part.split("-", 1)
            start_p, end_p = int(start_s), int(end_s)
            if not (1 <= start_p <= 65535 and 1 <= end_p <= 65535):
                raise ValueError(f"Port range out of bounds (1-65535): {part}")
            if end_p < start_p:
                raise ValueError(f"Invalid port range: {part}")
            ports.update(range(start_p, end_p + 1))
        else:
            port = int(part)
            if not 1 <= port <= 65535:
                raise ValueError(f"Port out of bounds (1-65535): {port}")
            ports.add(port)

    if not ports:
        raise ValueError(f"No valid ports found in '{port_spec}'.")
    return sorted(ports)
