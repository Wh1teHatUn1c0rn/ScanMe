# ScanMe

[![test](https://github.com/Wh1teHatUn1c0rn/ScanMe/actions/workflows/test.yml/badge.svg)](https://github.com/Wh1teHatUn1c0rn/ScanMe/actions/workflows/test.yml)
[![release](https://img.shields.io/github/v/release/Wh1teHatUn1c0rn/ScanMe)](https://github.com/Wh1teHatUn1c0rn/ScanMe/releases/latest)
[![python](https://img.shields.io/badge/python-3.10%E2%80%933.14-blue)](pyproject.toml)
[![license](https://img.shields.io/github/license/Wh1teHatUn1c0rn/ScanMe)](LICENSE)

A multithreaded TCP port scanner in Python: SYN and connect scans, decoys, IP fragmentation,
randomized port order and banner grabbing. Only scan hosts you own or are authorized to test.

![ScanMe connect scan of three ports: 22 filtered, 80 and 443 open with their banners](docs/demo.svg)

## Architecture

![ScanMe architecture: port scheduler, SYN or connect probes, reply matching, classification and banner grabbing](docs/architecture.drawio.svg)

The SVG carries its draw.io source, so it opens for editing in [draw.io](https://app.diagrams.net).

## Features

- **SYN scan** (`-sS`, raw half-open probes via scapy; needs root/Admin+Npcap) and **connect scan**
  (`-sT`, no privileges). Without a flag it picks SYN when privileged, connect otherwise.
- **Evasion:** decoys from spoofed source IPs (`-d`), 8-byte IP fragments (`-f`), randomized port
  order and an optional per-probe `--delay`.
- **Banner grabbing** on open ports (a `HEAD /` to silent web servers, over TLS where relevant).
- Multiple comma-separated targets; text or JSON output (`-o`).

## Install

```bash
pipx install git+https://github.com/Wh1teHatUn1c0rn/ScanMe.git
```

From a clone: `pip install -r requirements.txt && python3 scanme.py`. Releases also carry a wheel.

## Usage

```bash
scanme host.example -sT                                      # connect scan, no privileges
sudo scanme 10.0.0.5 -sS -p 22,80,443,8000-8100             # SYN scan of chosen ports
sudo scanme 10.0.0.5 -p 1-1000 -d 10.0.0.23,10.0.0.42 -f    # two decoys, fragmented
sudo scanme 10.0.0.5,10.0.0.6 -p 1-1024 -o results.json     # several targets, JSON out
```

`scanme -h` lists every option. Decoys work best on the local segment (edge filtering drops spoofed
packets). If `sudo` can't find a pipx install, use `sudo "$(which scanme)" ...`.

## Tests & releases

```bash
pip install -r requirements.txt pytest && pytest
```

Tests run against real local services and real scapy packets (open/closed/filtered, decoy counting,
fragmentation). CI runs on Python 3.10–3.14, Linux and Windows. Release provenance:
`gh attestation verify scanme_portscanner-*.whl --repo Wh1teHatUn1c0rn/ScanMe`.

## License

MIT, see [LICENSE](LICENSE).
