# ScanMe

A TCP port scanner in Python: SYN and connect scans, decoys, IP fragmentation, random port order and
banner grabbing. Only scan hosts you own or have permission to test.

![ScanMe connect scan of three ports: 22 filtered, 80 and 443 open with their banners](docs/demo.svg)

## Install

```bash
pipx install git+https://github.com/Wh1teHatUn1c0rn/ScanMe.git
```

Or from a clone: `pip install -r requirements.txt && python3 scanme.py`.

## Usage

```bash
scanme host.example -sT                                      # connect scan, no admin rights needed
sudo scanme 10.0.0.5 -sS -p 22,80,443,8000-8100             # SYN scan of chosen ports
sudo scanme 10.0.0.5 -p 1-1000 -d 10.0.0.23,10.0.0.42 -f    # two decoys, fragmented packets
sudo scanme 10.0.0.5,10.0.0.6 -p 1-1024 -o results.json     # two targets, JSON out
```

SYN scans need root, or Administrator with Npcap on Windows. Without `-sS` or `-sT` it uses a SYN
scan when it can and a connect scan otherwise. Decoys work best on the local network, because
routers drop spoofed packets. If `sudo` can't find a pipx install, run `sudo "$(which scanme)" ...`.
`scanme -h` lists every option.

![ScanMe architecture](docs/architecture.drawio.svg)

## Tests

```bash
pip install -r requirements.txt pytest && pytest
```

## License

MIT, see [LICENSE](LICENSE).
