# Python Network Scanner

A fast, zero-dependency Python 3 network & TCP port scanner built with the Python standard library.

## Features

- **Flexible Target Parsing**: Single IPs, hostnames, CIDR subnets (`192.168.1.0/24`), IP ranges (`192.168.1.1-50`), or comma-separated targets.
- **Host Discovery**: Cross-platform ICMP ping with optional TCP probe fallback, reverse DNS lookup, and local ARP table MAC resolution.
- **Concurrent TCP Port Scanning**: Scan `top` common ports, `all` (1–65535), custom ranges (`1-1024`), or explicit lists (`22,80,443`).
- **Service & Banner Grabbing**: Built-in service name lookup and optional banner grabbing (`--banner`).
- **Exportable Reports**: Clean terminal output plus JSON (`--json`) and CSV (`--csv`) export.

## Usage

Run directly with Python:

```bash
# Scan top ports on a single host
python main.py 127.0.0.1

# Discover live hosts on a local subnet without port scanning
python main.py 192.168.1.0/24 --discover-only

# Scan specific ports with banner grabbing and save to JSON
python main.py 192.168.1.10-20 -p 22,80,443,8000-8080 --banner --json scan.json

# Skip host discovery (treat hosts as up) and export CSV
python main.py example.com --skip-discovery -p 80,443 --csv report.csv
```

## Running Tests

```bash
python -m unittest discover -s tests -v
```
