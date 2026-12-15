#!/usr/bin/env python3
"""
Simple multithreaded TCP port scanner.

For educational use only. Scan ONLY systems you own or have explicit
permission to test (e.g. localhost, your own lab VMs, scanme.nmap.org).
"""

import argparse
import json
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

MIN_PORT, MAX_PORT = 1, 65535


def parse_ports(spec: str) -> list[int]:
    """Turn a string like '22,80,100-200' into a sorted list of unique ports."""
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start_s, end_s = part.split("-", 1)
            start, end = int(start_s), int(end_s)
            if start > end:
                raise ValueError(f"Invalid range: {part}")
            ports.update(range(start, end + 1))
        else:
            ports.add(int(part))
    if not ports:
        raise ValueError("No ports specified")
    if min(ports) < MIN_PORT or max(ports) > MAX_PORT:
        raise ValueError(f"Ports must be between {MIN_PORT} and {MAX_PORT}")
    return sorted(ports)


def service_name(port: int) -> str:
    """Best-effort service name lookup from the system's services database."""
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


def grab_banner(host: str, port: int, timeout: float) -> str:
    """Try to read a short banner from an open port. Returns '' if none."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            if port in (80, 8000, 8080, 8888):
                s.sendall(f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
            data = s.recv(256)
            return data.decode(errors="replace").strip().splitlines()[0][:100]
    except (OSError, IndexError):
        return ""


def scan_port(host: str, port: int, timeout: float, banner: bool) -> dict | None:
    """Return a result dict if the port is open, otherwise None."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        if s.connect_ex((host, port)) != 0:
            return None
    result = {"port": port, "service": service_name(port)}
    if banner:
        result["banner"] = grab_banner(host, port, timeout)
    return result


def scan(host: str, ports: list[int], timeout: float, threads: int, banner: bool) -> list[dict]:
    results = []
    with ThreadPoolExecutor(max_workers=threads) as pool:
        futures = [pool.submit(scan_port, host, p, timeout, banner) for p in ports]
        for fut in as_completed(futures):
            res = fut.result()
            if res:
                results.append(res)
    return sorted(results, key=lambda r: r["port"])


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Simple multithreaded TCP port scanner (authorized use only)."
    )
    p.add_argument("target", help="Hostname or IPv4 address to scan")
    p.add_argument("-p", "--ports", default="1-1024",
                   help="Ports to scan, e.g. 80 | 22,80,443 | 1-1024 (default: 1-1024)")
    p.add_argument("-t", "--timeout", type=float, default=0.5,
                   help="Connection timeout in seconds (default: 0.5)")
    p.add_argument("-T", "--threads", type=int, default=100,
                   help="Number of worker threads (default: 100)")
    p.add_argument("-b", "--banner", action="store_true",
                   help="Attempt basic banner grabbing on open ports")
    p.add_argument("-o", "--output", help="Save results to a JSON file")
    return p


def main() -> int:
    args = build_parser().parse_args()

    try:
        ports = parse_ports(args.ports)
        ip = socket.gethostbyname(args.target)
    except ValueError as e:
        print(f"[!] {e}", file=sys.stderr)
        return 2
    except socket.gaierror:
        print(f"[!] Could not resolve host: {args.target}", file=sys.stderr)
        return 2

    print(f"[*] Target: {args.target} ({ip})")
    print(f"[*] Scanning {len(ports)} port(s) with {args.threads} threads")
    print(f"[*] Started at {datetime.now():%Y-%m-%d %H:%M:%S}\n")

    start = time.perf_counter()
    try:
        results = scan(ip, ports, args.timeout, args.threads, args.banner)
    except KeyboardInterrupt:
        print("\n[!] Scan interrupted by user")
        return 130
    elapsed = time.perf_counter() - start

    if results:
        print(f"{'PORT':<8}{'STATE':<8}{'SERVICE':<14}BANNER")
        for r in results:
            print(f"{r['port']:<8}{'open':<8}{r['service']:<14}{r.get('banner', '')}")
    else:
        print("[-] No open ports found")

    print(f"\n[*] Done: {len(results)} open port(s) in {elapsed:.2f}s")

    if args.output:
        with open(args.output, "w") as f:
            json.dump({"target": args.target, "ip": ip, "open_ports": results}, f, indent=2)
        print(f"[*] Results saved to {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
