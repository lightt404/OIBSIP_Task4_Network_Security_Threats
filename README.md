#  WiFi Security Suite

A Windows-based WiFi security scanner with a local web dashboard. It scans nearby networks, scores each one for risk, flags possible evil-twin access points, and runs quick checks for DNS hijacking, SSL stripping and VPN status — all stored in a local SQLite database.

![Python](https://img.shields.io/badge/Python-3.8%2B-blue) ![Flask](https://img.shields.io/badge/Flask-Web%20UI-black) ![Platform](https://img.shields.io/badge/Platform-Windows-0078D6) ![SQLite](https://img.shields.io/badge/Storage-SQLite-003B57)

## Features

- **Network scanning** – SSID, BSSID, security type, signal strength, channel and vendor via `netsh wlan show networks mode=Bssid`
- **Risk scoring (0–100)** with five levels: Minimal, Low, Medium, High, Critical
- **Evil-twin detection** – flags the same SSID broadcast by APs from different vendors
- **DNS hijacking test** – resolves well-known domains and compares against expected IP ranges
- **SSL stripping test** – checks whether an HTTPS request gets downgraded
- **VPN detection** – looks for VPN/TAP/TUN/WireGuard adapters
- **Performance tests** – ping latency, packet loss and a rough bandwidth estimate
- **Continuous monitoring** – background rescans with alerts for new High/Critical networks
- **History and alerts** stored in SQLite; **JSON report export**
- **Dashboard** with live stats, search, risk filters and dark mode

## How the risk score works

| Factor | Points |
|---|---|
| Open / unknown security | +45 |
| WEP encryption | +40 |
| Legacy WPA | +25 |
| Suspicious SSID keyword (free, public, guest, hotspot…) | +20 |
| Hidden SSID | +15 |
| Extremely strong signal (>90%) | +15 |
| Unknown vendor (OUI not in lookup table) | +10 |

Score is capped at 100. Levels: **Critical** ≥75, **High** ≥55, **Medium** ≥35, **Low** ≥15, otherwise **Minimal**.

## Installation

```bash
git clone https://github.com/lightt404/wifi-security-suite.git
cd wifi-security-suite
pip install -r requirements.txt
```

## Usage

Run from an **Administrator** terminal on Windows (needed for WLAN scanning and firewall rules):

```bash
python wifi2.py
```

Then open <http://localhost:5000>. The server binds to `127.0.0.1` only.

## API

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/api/scan` | Scan and score networks |
| POST | `/api/monitor/start` · `/api/monitor/stop` | Control continuous monitoring |
| POST | `/api/dns/check` | DNS hijacking test |
| POST | `/api/ssl/check` | SSL stripping test |
| POST | `/api/vpn/check` | VPN status |
| GET | `/api/evil-twins` | Evil-twin detection |
| GET | `/api/performance` · `/api/bandwidth` | Network performance |
| GET | `/api/alerts` | Recent alerts |
| GET/POST | `/api/settings` | Read/update settings |
| GET | `/api/report` | Full JSON report |

## Database schema

`networks` (ssid, bssid, security, signal, channel, vendor, risk_score, first_seen, last_seen, times_seen) · `alerts` · `scan_history`. The database is created automatically on first run.

## Known limitations

- Windows only (uses `netsh` and `ipconfig`)
- The vendor table is small, so most APs show as "Unknown" and add +10 risk; evil-twin detection depends on known vendors, so expanding the OUI table will improve it
- Auto-disconnect and auto-firewall functions exist, but the settings toggles are not yet wired to trigger them
- Bandwidth figure is a ping-based estimate, not a real speed test
- Risk scoring is heuristic and meant for awareness, not a substitute for a professional audit

## Roadmap

- Full IEEE OUI database for vendor lookup
- Wire up auto-disconnect / auto-firewall settings
- Linux/macOS support
- Persist alerts across restarts in the dashboard

## Disclaimer

For defensive use on networks you own or are authorised to assess. The tool only passively lists nearby networks and tests your own connection — it does not attack or crack anything.

## Author

**Abhijit** — [LinkedIn](https://linkedin.com/in/abhijit-more) · [GitHub](https://github.com/lightt404)
