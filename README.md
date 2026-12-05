# CyberTrace 🔍

A network traffic analyzer built in Python to learn how network traffic works by analyzing it myself.

> 🚧 **Status:** Early development. This is a personal learning project.

## What it does (so far)

- Reads and parses network logs from `data/network_logs.txt`
- Counts traffic by protocol (TCP, UDP, ICMP)
- Counts how often each IP address appears

## Planned features

- [ ] Show top IP addresses (sorting)
- [ ] Show source and destination IPs
- [ ] Capture or import PCAP files
- [ ] Identify protocols (TCP, UDP, HTTP, DNS)
- [ ] Detect unusual traffic patterns
- [ ] Visualize packet flows
- [ ] Generate a network activity report

## Project structure

```
CyberTrace/
├── data/
│   └── network_logs.txt   # sample network logs
├── src/
│   └── analyzer.py        # log parsing and analysis
├── .gitignore
└── README.md
```

## Getting started

**Requirements:** Python 3.x

```bash
git clone https://github.com/nida179/CyberTrace.git
cd CyberTrace
python src/analyzer.py
```

## Tech stack

- **Now:** Python
- **Planned:** Scapy, Wireshark/tshark, React

## Why I'm building this

I'm a Computer Science student, and I started CyberTrace to get better at Python while applying what I've learned in Data Communication and Networks to real traffic data.

## Author

**Nida Hafiz**
GitHub: [@nida179](https://github.com/nida179)
