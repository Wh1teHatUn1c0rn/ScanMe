import json
import os
import socket
import struct
import sys
import threading

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import scanme  # noqa: E402


# ---------------------------------------------------------------- local services

def listener(banner=b"", http=False):
    """A TCP service on 127.0.0.1: sends a banner, answers HEAD like a web server, or stays silent."""
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)

    def serve():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            with conn:
                if banner:
                    conn.sendall(banner)
                if http:
                    conn.settimeout(2)
                    try:
                        if conn.recv(1024).startswith(b"HEAD"):
                            conn.sendall(b"HTTP/1.0 200 OK\r\nServer: TestServer/1.0\r\n\r\n")
                    except OSError:
                        pass
                else:
                    conn.settimeout(1.5)
                    try:
                        conn.recv(1024)
                    except OSError:
                        pass

    threading.Thread(target=serve, daemon=True).start()
    return srv, srv.getsockname()[1]


def closed_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


# Windows takes about 2 seconds to refuse a closed local port
TIMEOUT = 2.5 if os.name == "nt" else 1.0


# ---------------------------------------------------------------- unit

def test_parse_ports():
    assert scanme.parse_ports("22, 80,8000-8002, 80") == [22, 80, 8000, 8001, 8002]
    assert scanme.parse_ports("10-8") == [8, 9, 10]
    with pytest.raises(ValueError):
        scanme.parse_ports("0,70000")


def test_connect_probe_open_and_closed():
    srv, port = listener()
    try:
        assert scanme.connect_probe("127.0.0.1", port, TIMEOUT) == "open"
        assert scanme.connect_probe("127.0.0.1", closed_port(), TIMEOUT) == "closed"
    finally:
        srv.close()


def test_banner_from_service_that_speaks_first():
    srv, port = listener(banner=b"SSH-2.0-OpenSSH_9.6 test\r\n")
    try:
        assert scanme.grab_banner("127.0.0.1", "127.0.0.1", port, 1.0) == "SSH-2.0-OpenSSH_9.6 test"
    finally:
        srv.close()


def test_banner_from_silent_web_server_uses_head(monkeypatch):
    srv, port = listener(http=True)
    monkeypatch.setattr(scanme, "HTTP_PORTS", {port})
    try:
        assert scanme.grab_banner("127.0.0.1", "127.0.0.1", port, 1.0) == "HTTP/1.0 200 OK | Server: TestServer/1.0"
    finally:
        srv.close()


# ---------------------------------------------------------------- SYN logic with real scapy packets

scapy = pytest.importorskip("scapy.all")
IP, TCP, ICMP = scapy.IP, scapy.TCP, scapy.ICMP
TARGET, SPORT = "192.0.2.10", 45000


def test_classify_syn_ack_rst_and_icmp():
    states = {22: "filtered", 23: "filtered", 24: "filtered", 25: "filtered"}
    scanme.classify_reply(IP(src=TARGET) / TCP(sport=22, dport=SPORT, flags="SA"), TARGET, SPORT, states)
    scanme.classify_reply(IP(src=TARGET) / TCP(sport=23, dport=SPORT, flags="RA"), TARGET, SPORT, states)
    unreachable = IP(src="198.51.100.1") / ICMP(type=3, code=13) / IP(src="10.0.0.1", dst=TARGET) / TCP(sport=SPORT, dport=24)
    scanme.classify_reply(unreachable, TARGET, SPORT, states)
    scanme.classify_reply(IP(src="203.0.113.5") / TCP(sport=25, dport=SPORT, flags="SA"), TARGET, SPORT, states)   # someone else
    assert states == {22: "open", 23: "closed", 24: "filtered", 25: "filtered"}


def test_rst_never_downgrades_open():
    states = {22: "filtered"}
    scanme.classify_reply(IP(src=TARGET) / TCP(sport=22, dport=SPORT, flags="SA"), TARGET, SPORT, states)
    scanme.classify_reply(IP(src=TARGET) / TCP(sport=22, dport=SPORT, flags="R"), TARGET, SPORT, states)
    assert states[22] == "open"


class FakeTarget:
    """Stands in for the network: answers each probe the way a host with these ports would."""

    def __init__(self, open_ports, closed_ports):
        self.open, self.closed = open_ports, closed_ports
        self.prn, self.decoys, self.fragmented = None, [], 0

    def sniffer(self, filter=None, prn=None, store=False, iface=None):   # AsyncSniffer replacement
        self.prn = prn
        outer = self

        class Sniffer:
            def start(self):
                pass

            def stop(self):
                outer.prn = None
        return Sniffer()

    def send(self, pkt, verbose=False):
        packets = pkt if isinstance(pkt, list) else [pkt]
        first = packets[0]
        if str(first[IP].src).startswith("10.99."):          # a decoy probe: its replies go to the decoy, not us
            self.decoys.append(first[IP].src)
            return
        if len(packets) > 1:
            self.fragmented += 1
            sport, dport = struct.unpack(">HH", bytes(first[IP].payload)[:4])   # TCP ports from the first fragment
        else:
            sport, dport = first[TCP].sport, first[TCP].dport
        if dport in self.open:
            self.prn(IP(src=TARGET) / TCP(sport=dport, dport=sport, flags="SA"))
        elif dport in self.closed:
            self.prn(IP(src=TARGET) / TCP(sport=dport, dport=sport, flags="RA"))


@pytest.mark.parametrize("fragment", [False, True])
def test_syn_scan_end_to_end(monkeypatch, fragment):
    target = FakeTarget(open_ports={22, 443}, closed_ports={23, 80})
    monkeypatch.setattr(scapy, "AsyncSniffer", target.sniffer)
    monkeypatch.setattr(scapy, "send", target.send)
    states = scanme.syn_scan(TARGET, [22, 23, 80, 443, 8080], timeout=0.01, decoys=["10.99.0.1", "10.99.0.2"],
                             fragment=fragment, delay=0, retries=1)
    assert states == {22: "open", 23: "closed", 80: "closed", 443: "open", 8080: "filtered"}
    assert len(target.decoys) == 2 * 5 + 2 * 1      # every port once, then the unanswered one again
    assert target.fragmented == (6 if fragment else 0)


# ---------------------------------------------------------------- CLI

def test_cli_connect_scan_with_json_output(tmp_path, capsys):
    srv, port = listener(banner=b"220 test FTP\r\n")
    out = tmp_path / "scan.json"
    try:
        code = scanme.main(["127.0.0.1", "-sT", "-p", f"{port},{closed_port()}", "--show-closed",
                            "--timeout", str(TIMEOUT), "-o", str(out)])
    finally:
        srv.close()
    report = json.loads(out.read_text())
    states = {row["port"]: row["state"] for row in report[0]["results"]}
    assert code == 0 and states[port] == "open" and "closed" in states.values()
    assert next(r for r in report[0]["results"] if r["port"] == port)["banner"] == "220 test FTP"


def test_cli_refuses_raw_packets_without_privileges(monkeypatch, capsys):
    monkeypatch.setattr(scanme, "is_privileged", lambda: False)
    with pytest.raises(SystemExit):
        scanme.main(["127.0.0.1", "-f"])
    assert "raw packets" in capsys.readouterr().err
