# ScanMe

[![test](https://github.com/Wh1teHatUn1c0rn/ScanMe/actions/workflows/test.yml/badge.svg)](https://github.com/Wh1teHatUn1c0rn/ScanMe/actions/workflows/test.yml)
[![release](https://img.shields.io/github/v/release/Wh1teHatUn1c0rn/ScanMe)](https://github.com/Wh1teHatUn1c0rn/ScanMe/releases/latest)
[![python](https://img.shields.io/badge/python-3.10%E2%80%933.14-blue)](pyproject.toml)
[![license](https://img.shields.io/github/license/Wh1teHatUn1c0rn/ScanMe)](LICENSE)

A multithreaded TCP port scanner written in Python, with SYN scanning, decoys,
IP fragmentation, randomized port order and banner grabbing.

Only scan hosts you own or are authorized to test.

![ScanMe connect scan of three ports: 22 filtered, 80 and 443 open with their banners](docs/demo.svg)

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
pipx install git+https://github.com/Wh1teHatUn1c0rn/ScanMe.git     # puts `scanme` on your PATH
```

From a clone instead: `pip install -r requirements.txt`, then run `python3 scanme.py`. Each [release](https://github.com/Wh1teHatUn1c0rn/ScanMe/releases) also carries a wheel.

## Usage

```bash
# connect scan of the first 1024 ports, no privileges needed
scanme scanme.example.com -sT

# SYN scan of chosen ports and ranges
sudo scanme 10.0.0.5 -sS -p 22,80,443,8000-8100

# SYN scan with two decoys and fragmented probes, slowed down a little
sudo scanme 10.0.0.5 -p 1-1000 -d 10.0.0.23,10.0.0.42 -f --delay 0.05

# several targets, every port state listed, results saved as JSON
sudo scanme 10.0.0.5,10.0.0.6 -p 1-1024 --show-closed -o results.json
```

Run `scanme -h` for every option. If `sudo` cannot find a `scanme` installed with pipx, run `sudo "$(which scanme)" ...`.

## Notes

- Decoy packets carry spoofed source addresses. Many networks drop those at the edge (egress filtering), so decoys work best on the local segment.
- Windows takes about 2 seconds to refuse a connection to a closed port, so connect scans on Windows default to a 2.5 second timeout. A shorter `--timeout` there reports closed ports as filtered.
- On Linux the kernel answers a SYN-ACK to a SYN scan with a RST, so half-open probes do not leave connections hanging on the target.

## Tests

```bash
pip install -r requirements.txt pytest
pytest
```

- **Real local services:** open, closed and banner-grabbing checks run against services the tests start on 127.0.0.1. That covers a service that speaks first, a silent web server that answers `HEAD`, and a closed port.
- **SYN logic with real scapy packets:**
  - SYN-ACK, RST and ICMP-unreachable replies are classified correctly.
  - A full SYN scan runs against a simulated host, with and without fragmentation, and counts the decoy probes.
- **Command line:** JSON output, and the refusal to send raw packets without privileges.

GitHub Actions runs the suite on Python 3.10 to 3.14 on Linux, plus Windows. It also checks that the built package installs and runs.

## Verifying a download

Release files are built by GitHub Actions, which signs a record of how each one was built.
To check that a file you downloaded came from this repository's CI, use the GitHub CLI:

```bash
gh attestation verify scanme_portscanner-2.0.0-py3-none-any.whl --repo Wh1teHatUn1c0rn/ScanMe
```

## License

MIT, see [LICENSE](LICENSE).
