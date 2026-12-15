# 🔍 Python Port Scanner

A lightweight, multithreaded TCP port scanner written in pure Python (standard library only). I built it to understand how port scanning works under the hood: TCP connections, sockets, timeouts and concurrency.

> ⚠️ **Legal / ethical notice:** Use this only on systems you own or have written permission to test (your own machine, lab VMs, or targets that allow it such as `scanme.nmap.org`). Unauthorized scanning may be illegal.

## Features
- TCP connect scan on single ports, lists, and ranges (`80`, `22,80,443`, `1-1024`)
- Multithreaded for speed (configurable thread count)
- Service name lookup for open ports
- Optional basic banner grabbing
- JSON export of results
- Input validation and clean error messages
- Unit tests

## Requirements
- Python 3.10+
- No external dependencies

## Usage

```bash
# Scan the default range (1-1024) on your own machine
python3 scanner.py 127.0.0.1

# Scan specific ports with banner grabbing
python3 scanner.py scanme.nmap.org -p 22,80,443 -b

# Faster scan of a wider range, saved to JSON
python3 scanner.py 192.168.1.10 -p 1-5000 -T 200 -t 0.3 -o results.json
```

### Options

| Flag | Description | Default |
|---|---|---|
| `-p`, `--ports` | Ports to scan | `1-1024` |
| `-t`, `--timeout` | Per-connection timeout (seconds) | `0.5` |
| `-T`, `--threads` | Worker threads | `100` |
| `-b`, `--banner` | Try to grab a service banner | off |
| `-o`, `--output` | Save results to a JSON file | none |

### Example output (illustrative)

```
[*] Target: scanme.nmap.org (45.33.32.156)
[*] Scanning 3 port(s) with 100 threads

PORT    STATE   SERVICE       BANNER
22      open    ssh           SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13
80      open    http          HTTP/1.1 200 OK

[*] Done: 2 open port(s) in 0.61s
```

## How it works
1. Ports are parsed and validated from the `-p` argument.
2. A thread pool calls `socket.connect_ex()` on each port. A return value of `0` means the TCP three-way handshake succeeded, so the port is **open**.
3. For open ports, the service name is looked up and, optionally, a banner is read from the service.
4. Results are printed as a table and optionally saved as JSON.

## Run the tests
```bash
python3 -m unittest -v
```

## Limitations
- TCP connect scans only (no SYN/stealth or UDP scanning), so it is easy for firewalls and IDS to detect.
- IPv4 only.
- Closed and filtered ports are not distinguished.

## Ideas for future improvements
- [ ] Distinguish closed vs filtered ports
- [ ] IPv6 support
- [ ] Scan a CIDR range / list of hosts
- [ ] Simple OS/service fingerprinting
- [ ] CSV / HTML report output
- [ ] Progress bar

## What I learned
- How the TCP handshake maps to `connect_ex()` return codes
- Using `ThreadPoolExecutor` for I/O-bound work
- Writing a CLI with `argparse`
- Validating untrusted input and writing unit tests

## License
MIT, see [LICENSE](LICENSE).
