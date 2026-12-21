# PHANTOM Security Toolkit

A suite of 8 security tools written in C/C++, organized as a portfolio-grade project.

---

## Tools

| Tool | Binary | Language | Root? |
|------|--------|----------|-------|
| IDS | `phantom-ids` | C99 | Yes |
| Packet Sniffer | `phantom-sniffer` | C99 | Yes |
| HTTP Server | `phantom-httpd` | C11 | No |
| Port Scanner | `phantom-scan` | C99 | Yes (SYN) |
| DNS Resolver | `phantom-dns` | C99 | No |
| BOF Study | `vuln / defended / exploit_demo` | C11 | No |
| ARP Monitor | `phantom-arp` | C99 | Yes |
| PE/ELF Analyzer | `phantom-analyzer` | C++17 | No |

---

## Build

```bash
# All tools at once
make all

# Single tool
make ids
make sniffer
make httpd
make port-scanner
make dns-resolver
make bof-study
make arp-monitor
make pe-elf-analyzer

# Clean
make clean
```

### Dependencies

```bash
# Ubuntu / Debian
sudo apt install build-essential gcc g++ libpcap-dev

# Fedora / RHEL
sudo dnf install gcc gcc-c++ libpcap-devel
```

### Tests

```bash
make -C common test          # shared scope guardrail unit tests
make -C port-scanner test    # CLI + scope guardrails (loopback only)
make -C arp-monitor test     # scope guardrails (loopback only)
make -C dns-resolver test    # DNS packet builder/parser (synthetic packets)
make -C ids test             # IDS rule matcher (synthetic frames; no pcap)
make -C httpd test           # path safety, parser and end-to-end checks
```

`dns-resolver/tests/test_packet.c` builds and parses synthetic DNS messages:
label and wire-name length limits, compression pointers and loops, truncated
questions and answers, RDATA length checks, and clamped TXT strings.
`ids/tests/test_rules.c` feeds synthetic Ethernet/IPv4/TCP/ICMP frames to
`rules.c` and checks SYN/ICMP thresholds, HTTP-on-non-standard-port and
suspicious-port alerts, plus malformed inputs: bad version/IHL, impossible
`tot_len`, fragments, short TCP headers, invalid data offsets and payloads
past the IP length. The unit tests also build with MinGW on Windows (IDS
uses the test-only shim headers in `ids/tests/shim`); `phantom-dns` and
`phantom-ids` themselves still require Linux.

---

## Usage

### 1. IDS — Intrusion Detection System
```bash
sudo ./ids/phantom-ids -i eth0 -t 10 -l alerts.log
```
- Detects port scans, ICMP floods, suspicious ports
- Alerts to terminal (color-coded) + log file

### 2. Packet Sniffer
```bash
sudo ./sniffer/phantom-sniffer -i eth0 --proto tcp --port 80 --payload
sudo ./sniffer/phantom-sniffer -i eth0 --hex --proto udp
```

### 3. HTTP Server
```bash
./httpd/phantom-httpd --port 8080 --root ./www --log access.log
curl http://localhost:8080/health   # built-in health endpoint
```

Static files are served only from inside `--root`. The request path is percent-decoded, then rejected (400) if it does not start with `/` or contains `.`/`..` segments, backslashes or an encoded NUL. It is resolved with `realpath()` and refused (403) if it ends up outside the root, including through symlinks. Tests: `make -C httpd test`.

### 4. Port Scanner
```bash
# Connect scan (no root needed)
./port-scanner/phantom-scan 192.168.1.1 -p 1-1024 -sV

# SYN stealth scan (root required)
sudo ./port-scanner/phantom-scan 192.168.1.1 -sS --top-ports 100 --oJ out.json

# Explicit CIDR allowlist: the target must match one of the ranges
./port-scanner/phantom-scan 192.168.1.10 -p 22,80 --scope scope.txt

# Validate a target against the scope without sending any packets
./port-scanner/phantom-scan 127.0.0.1 --scope scope.txt --check-scope

# Public addresses need an explicit acknowledgement (written permission only)
./port-scanner/phantom-scan 203.0.113.10 --scope scope.txt --authorised-scope
```

`phantom-scan` runs a scope check before it opens a socket. By default only
loopback, RFC1918, link-local and CGNAT addresses are allowed. `--scope FILE`
adds an explicit allowlist (one IP or CIDR per line, `#` comments and blank
lines ignored). Any public address is refused with exit code 2 unless
`--authorised-scope` is also given; public ranges in a scope file still need
that flag. Every run prints a `Scope:` line (also visible in `--check-scope`
output) so the authorisation used is recorded with the results.

### 5. DNS Resolver
```bash
./dns-resolver/phantom-dns example.com
./dns-resolver/phantom-dns example.com MX --server 1.1.1.1
./dns-resolver/phantom-dns example.com --recursive --trace
./dns-resolver/phantom-dns --ptr 8.8.8.8
./dns-resolver/phantom-dns example.com --json
```

### 6. Buffer Overflow Study
```bash
cd bof-study && make

# See vulnerable vs defended side by side
./exploit_demo          # visualise payload anatomy
./vuln                  # deliberately vulnerable
./defended $(python3 -c "print('A'*200)")  # triggers canary abort

# Disable ASLR for full demo (root required)
make disable-aslr
```

### 7. ARP Monitor / Spoofer
```bash
# Monitor mode — detect ARP spoofing on your network
sudo ./arp-monitor/phantom-arp --mode monitor -i eth0 -v

# Spoof mode — educational MITM demo (authorized networks ONLY)
sudo ./arp-monitor/phantom-arp --mode spoof -i eth0 \
     --target 192.168.1.100 --gateway 192.168.1.1

# Explicit allowlist and a dry run that checks both addresses
sudo ./arp-monitor/phantom-arp --mode spoof -i eth0 \
     --target 192.168.1.100 --gateway 192.168.1.1 \
     --scope scope.txt --check-scope

# Public addresses additionally require --authorised-scope
sudo ./arp-monitor/phantom-arp --mode spoof -i eth0 \
     --target 203.0.113.10 --gateway 203.0.113.10 \
     --scope scope.txt --authorised-scope
```

Spoof mode applies the same guardrail to both `--target` and `--gateway`:
non-public addresses are allowed by default, `--scope FILE` restricts them to
an explicit CIDR allowlist, and public addresses are refused (exit code 2)
unless `--authorised-scope` is given. The scope is printed and written to the
anomaly log at startup. Monitor mode is passive; it logs the scope but does not
target anything. `--check-scope` validates the addresses and exits without
opening a socket or sending ARP packets.

### 8. PE/ELF Analyzer
```bash
# Analyze any binary
./pe-elf-analyzer/phantom-analyzer /bin/ls
./pe-elf-analyzer/phantom-analyzer malware.exe
./pe-elf-analyzer/phantom-analyzer malware.exe --json
./pe-elf-analyzer/phantom-analyzer /bin/bash --strings-only
./pe-elf-analyzer/phantom-analyzer /bin/bash --sections-only
```

---

## Architecture

Each tool follows Google C/C++ Style Guide conventions:
- Modular source: `src/` per concern
- Shared types in `include/`
- No external dependencies except `libpcap` (sniffer only) and `pthreads`
- RAII in C++ tools, no malloc/free — `std::vector`/`std::ifstream`
- Graceful SIGINT handling in all tools

---

## Disclaimer

These tools are for **educational and authorized testing only**.
- IDS, sniffer, port scanner: use only on networks you own or have permission to test
- ARP spoofer: illegal to use on networks without explicit written permission
- BOF study: `vuln` is intentionally vulnerable — do not expose it

`phantom-scan` and `phantom-arp` enforce this in code: they refuse public
targets unless `--authorised-scope` is given, and `--scope FILE` restricts them
to an explicit CIDR allowlist. The active scope is logged with every run.

---

*PHANTOM Security Toolkit — SRMIST NWC Department*
