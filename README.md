# ScanMe

A multithreaded TCP port scanner written in Python, with SYN scanning, decoys,
IP fragmentation, randomized port order and banner grabbing.

Only scan hosts you own or are authorized to test.

## Features

- **Two scan modes**
  - SYN scan (`-sS`): raw half-open probes through scapy. Needs root on Linux and macOS, or Administrator plus [Npcap](https://npcap.com) on Windows.
  - Connect scan (`-sT`): full TCP connections, works without privileges.
  - Without either flag, ScanMe picks SYN when it has privileges and connect otherwise.
- **Correct port states:** SYN-ACK means open, RST means closed, no answer or an ICMP "administratively prohibited" means filtered.
- **Decoys** (`-d`): extra SYN probes from spoofed source IPs, mixed in with the real ones.
- **Fragmentation** (`-f`): splits each SYN probe into 8-byte IP fragments. Replies are matched with a sniffer, so fragmented probes are still classified correctly.
- **Randomized port order**, plus an optional random delay between probes (`--delay`).
- **Banner grabbing** for open ports. Silent services get a `HEAD /` request, over TLS on TLS ports, so web servers report their status line and `Server` header.
- **Multithreading** for connect scans and banner grabbing.
- **Several targets** in one run, comma-separated.
- **Output** to plain text or JSON (`-o results.json`).

## Install

```bash
git clone https://github.com/Wh1teHatUn1c0rn/ScanMe.git
cd ScanMe
pip install -r requirements.txt
```

## Usage

```bash
# connect scan of the first 1024 ports, no privileges needed
python3 scanme.py scanme.example.com -sT

# SYN scan of chosen ports and ranges
sudo python3 scanme.py 10.0.0.5 -sS -p 22,80,443,8000-8100

# SYN scan with two decoys and fragmented probes, slowed down a little
sudo python3 scanme.py 10.0.0.5 -p 1-1000 -d 10.0.0.23,10.0.0.42 -f --delay 0.05

# several targets, every port state listed, results saved as JSON
sudo python3 scanme.py 10.0.0.5,10.0.0.6 -p 1-1024 --show-closed -o results.json
```

Run `python3 scanme.py -h` for every option.

## Notes

- Decoy packets carry spoofed source addresses. Many networks drop those at the edge (egress filtering), so decoys work best on the local segment.
- Windows takes about 2 seconds to refuse a connection to a closed port, so connect scans on Windows default to a 2.5 second timeout. A shorter `--timeout` there reports closed ports as filtered.
- On Linux the kernel answers a SYN-ACK to a SYN scan with a RST, so half-open probes do not leave connections hanging on the target.

## License

MIT, see [LICENSE](LICENSE).
