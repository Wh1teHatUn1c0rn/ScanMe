#!/usr/bin/env python3
"""ScanMe: a multithreaded TCP port scanner with SYN scanning, decoys,
fragmentation, randomized port order and banner grabbing.

Only scan hosts you own or are authorized to test.
"""
import argparse
import ipaddress
import json
import os
import random
import socket
import ssl
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

try:
    from termcolor import colored
except ImportError:  # colors are optional
    def colored(text, *_args, **_kwargs):
        return text

__version__ = "2.0.0"

TLS_PORTS = {443, 465, 636, 853, 993, 995, 8443}
HTTP_PORTS = {80, 81, 591, 3000, 5000, 8000, 8008, 8080, 8081, 8888}
# ICMP "destination unreachable" codes that mean a firewall dropped the probe
ICMP_FILTERED_CODES = {1, 2, 3, 9, 10, 13}


# ---------------------------------------------------------------- helpers

def parse_ports(spec):
    """'22,80,8000-8010' -> sorted list of unique ports."""
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = (int(x) for x in part.split("-", 1))
            if lo > hi:
                lo, hi = hi, lo
            ports.update(range(lo, hi + 1))
        else:
            ports.add(int(part))
    bad = [p for p in ports if not 1 <= p <= 65535]
    if bad:
        raise ValueError(f"ports must be between 1 and 65535, got {bad[:3]}")
    return sorted(ports)


def service_name(port):
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return ""


def is_privileged():
    if os.name == "nt":
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return os.geteuid() == 0


# ---------------------------------------------------------------- banner grabbing

def grab_banner(host, ip, port, timeout):
    """Read what the service says first. Silent services get a HEAD request,
    over TLS for TLS ports, so web servers report their status and Server header."""
    try:
        sock = socket.create_connection((ip, port), timeout=timeout)
    except OSError:
        return ""
    try:
        sock.settimeout(timeout)
        if port in TLS_PORTS:
            # Banner grabbing only: no credentials or data are sent, and scanners must be
            # able to read services with self-signed or mismatched certificates.
            ctx = ssl.create_default_context()
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(sock, server_hostname=host)
        data = b""
        if port not in TLS_PORTS and port not in HTTP_PORTS:
            try:
                data = sock.recv(1024)
            except (socket.timeout, OSError):
                data = b""
        if not data:
            sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: ScanMe\r\n\r\n".encode())
            try:
                data = sock.recv(2048)
            except (socket.timeout, OSError):
                data = b""
        text = data.decode("utf-8", errors="replace").strip()
        if text.startswith("HTTP/"):
            lines = text.splitlines()
            server = next((l.split(":", 1)[1].strip() for l in lines if l.lower().startswith("server:")), "")
            return lines[0] + (f" | Server: {server}" if server else "")
        return text.splitlines()[0][:120] if text else ""
    except (OSError, ssl.SSLError):
        return ""
    finally:
        try:
            sock.close()
        except OSError:
            pass


# ---------------------------------------------------------------- connect scan

def connect_probe(ip, port, timeout):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((ip, port))
        return "open"
    except ConnectionRefusedError:
        return "closed"
    except (socket.timeout, OSError):
        return "filtered"
    finally:
        sock.close()


def connect_scan(ip, ports, timeout, threads, delay):
    states = {}

    def task(port):
        if delay:
            time.sleep(random.uniform(0, delay))
        states[port] = connect_probe(ip, port, timeout)

    with ThreadPoolExecutor(max_workers=threads) as pool:
        list(pool.map(task, ports))
    return states


# ---------------------------------------------------------------- SYN scan (scapy)

def classify_reply(pkt, ip, sport, states, lock=None):
    """Update `states` from one sniffed packet: SYN-ACK open, RST closed, ICMP unreachable filtered."""
    from scapy.all import IP, TCP, ICMP
    lock = lock or threading.Lock()
    if pkt.haslayer(TCP) and pkt.haslayer(IP) and pkt[IP].src == ip and pkt[TCP].dport == sport:
        port = pkt[TCP].sport
        if port not in states:
            return
        flags = int(pkt[TCP].flags)
        with lock:
            if flags & 0x12 == 0x12:                              # SYN-ACK
                states[port] = "open"
            elif flags & 0x04 and states[port] != "open":         # RST
                states[port] = "closed"
    elif pkt.haslayer(ICMP) and pkt[ICMP].type == 3 and pkt[ICMP].code in ICMP_FILTERED_CODES:
        inner = pkt[ICMP].payload
        if inner.haslayer(TCP) and inner[TCP].sport == sport and inner[TCP].dport in states:
            with lock:
                states[inner[TCP].dport] = "filtered"


def syn_scan(ip, ports, timeout, decoys, fragment, delay, retries):
    """Send SYN probes from one source port and read every reply with a sniffer.

    Matching replies by source port (instead of scapy's sr1) is what makes
    fragmented probes work: a reply never matches the fragments it answers.
    """
    from scapy.all import IP, TCP, AsyncSniffer, conf, send

    loopback = ipaddress.ip_address(ip).is_loopback
    if loopback:
        from scapy.all import L3RawSocket
        conf.L3socket = L3RawSocket

    sport = random.randint(40000, 60000)
    states = {p: "filtered" for p in ports}
    lock = threading.Lock()

    def on_reply(pkt):
        classify_reply(pkt, ip, sport, states, lock)

    bpf = f"src host {ip} and ((tcp and dst port {sport}) or icmp)"
    sniffer = AsyncSniffer(filter=bpf, prn=on_reply, store=False,
                           iface=conf.loopback_name if loopback else None)
    sniffer.start()
    time.sleep(0.5)  # give the sniffer time to attach

    try:
        for attempt in range(retries + 1):
            pending = [p for p in ports if states[p] == "filtered"]
            if not pending:
                break
            random.shuffle(pending)
            for port in pending:
                for decoy in decoys:
                    send(IP(src=decoy, dst=ip) / TCP(sport=random.randint(1025, 65535), dport=port, flags="S"),
                         verbose=False)
                probe = IP(dst=ip) / TCP(sport=sport, dport=port, flags="S", seq=random.randint(0, 2**32 - 1))
                send(probe.fragment(8) if fragment else probe, verbose=False)
                if delay:
                    time.sleep(random.uniform(0, delay))
            time.sleep(timeout)
    finally:
        sniffer.stop()
    return states


# ---------------------------------------------------------------- main

def scan_target(target, args, mode):
    try:
        ip = socket.gethostbyname(target)
    except OSError as e:
        print(colored(f"[!] Cannot resolve {target}: {e}", "red"))
        return None

    ports = list(args.ports)
    if not args.no_randomize:
        random.shuffle(ports)
    print(colored(f"\n[*] Scanning {target} ({ip}): {len(ports)} ports, {mode} scan", "cyan"))
    started = time.time()

    if mode == "syn":
        states = syn_scan(ip, ports, args.timeout, args.decoys, args.fragment, args.delay, args.retries)
    else:
        states = connect_scan(ip, ports, args.timeout, args.threads, args.delay)

    open_ports = sorted(p for p, s in states.items() if s == "open")
    banners = {}
    if open_ports and not args.no_banners:
        with ThreadPoolExecutor(max_workers=min(args.threads, len(open_ports))) as pool:
            for port, banner in zip(open_ports, pool.map(lambda p: grab_banner(target, ip, p, args.timeout + 1), open_ports)):
                banners[port] = banner

    results = []
    for port in sorted(states):
        state = states[port]
        if state != "open" and not args.show_closed:
            continue
        results.append({"port": port, "state": state, "service": service_name(port), "banner": banners.get(port, "")})
        color = {"open": "green", "closed": "red"}.get(state, "yellow")
        line = f"  {port:>5}/tcp  {state:<9} {service_name(port):<14} {banners.get(port, '')}"
        print(colored(line.rstrip(), color))

    counts = {s: sum(1 for v in states.values() if v == s) for s in ("open", "closed", "filtered")}
    print(colored(f"[*] Done in {time.time() - started:.1f}s: {counts['open']} open, "
                  f"{counts['closed']} closed, {counts['filtered']} filtered", "cyan"))
    return {"target": target, "ip": ip, "mode": mode, "results": results, "counts": counts}


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="scanme",
        description="ScanMe: TCP port scanner with SYN scanning, decoys, fragmentation and banner grabbing. "
                    "Only scan hosts you are authorized to test.")
    parser.add_argument("--version", action="version", version=f"ScanMe {__version__}")
    parser.add_argument("target", help="host or IP; several can be comma-separated")
    parser.add_argument("-p", "--ports", default="1-1024", help="ports and ranges, e.g. 22,80,8000-8100 (default 1-1024)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("-sS", "--syn", action="store_true", help="SYN scan with raw packets (needs root, or Npcap on Windows)")
    mode.add_argument("-sT", "--connect", action="store_true", help="full TCP connect scan (no privileges needed)")
    parser.add_argument("-t", "--threads", type=int, default=50, help="threads for connect scans and banners (default 50)")
    parser.add_argument("--timeout", type=float, default=None,
                        help="seconds to wait for replies (default 1.0; 2.5 for connect scans on Windows, "
                             "which takes about 2 seconds to refuse a closed port)")
    parser.add_argument("--retries", type=int, default=1, help="extra SYN rounds for unanswered ports (default 1)")
    parser.add_argument("--delay", type=float, default=0.0, help="random delay up to N seconds between probes")
    parser.add_argument("-d", "--decoys", default="", help="comma-separated decoy source IPs (SYN scan only)")
    parser.add_argument("-f", "--fragment", action="store_true", help="split SYN probes into 8-byte IP fragments (SYN scan only)")
    parser.add_argument("--no-randomize", action="store_true", help="scan ports in order")
    parser.add_argument("--no-banners", action="store_true", help="skip banner grabbing")
    parser.add_argument("--show-closed", action="store_true", help="list closed and filtered ports too")
    parser.add_argument("-o", "--output", help="save results; .json gives JSON, anything else plain text")
    args = parser.parse_args(argv)

    try:
        args.ports = parse_ports(args.ports)
    except ValueError as e:
        parser.error(str(e))
    args.decoys = [d.strip() for d in args.decoys.split(",") if d.strip()]

    privileged = is_privileged()
    if args.syn or args.decoys or args.fragment:
        mode = "syn"
        if not privileged:
            parser.error("SYN scans, decoys and fragmentation send raw packets: run as root (sudo), "
                         "or as Administrator with Npcap on Windows. Use -sT for a connect scan.")
    elif args.connect:
        mode = "connect"
    else:
        mode = "syn" if privileged else "connect"
    if args.timeout is None:
        args.timeout = 2.5 if (os.name == "nt" and mode == "connect") else 1.0

    reports = []
    try:
        for target in (t.strip() for t in args.target.split(",") if t.strip()):
            report = scan_target(target, args, mode)
            if report:
                reports.append(report)
    except KeyboardInterrupt:
        print(colored("\n[!] Interrupted.", "red"))

    if args.output and reports:
        with open(args.output, "w", encoding="utf-8") as fh:
            if args.output.lower().endswith(".json"):
                json.dump(reports, fh, indent=2)
            else:
                for r in reports:
                    fh.write(f"# {r['target']} ({r['ip']}), {r['mode']} scan\n")
                    for row in r["results"]:
                        fh.write(f"{row['port']}/tcp {row['state']} {row['service']} {row['banner']}".rstrip() + "\n")
        print(colored(f"[*] Results saved to {args.output}", "blue"))
    return 0 if reports else 1


if __name__ == "__main__":
    sys.exit(main())
