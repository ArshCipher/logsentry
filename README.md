# LogSentry

Real-time Python log analyzer for spotting suspicious login attempts in system logs. Uses async I/O (`asyncio` + `uvloop`), `IsolationForest` anomaly detection, MaxMind GeoIP2 lookups, and Plotly charts to flag brute-force attempts and unusual access patterns.

## Features

- **Real-time log watching:** Monitors log files continuously with `watchdog` and `aiofiles`
- **GeoIP lookup:** Maps source IPs to geographic locations using MaxMind GeoLite2
- **Anomaly detection:** Flags unusual login patterns with scikit-learn's `IsolationForest`
- **CLI interface:** Command-line workflow built with `typer`
- **Visualizations:** Generates interactive heatmaps and geo plots with `plotly`
- **Export formats:** Writes results to JSON, CSV, or SQLite
- **Firewall blocking:** Optional IP blocking via `iptables` on Linux

## Installation

```bash
git clone https://github.com/ArshCipher/logsentry.git
cd logsentry
pip install -r requirements.txt
pip install -e .
```

Requires Python 3.11+.

## Usage

```bash
logsentry --help
```

## License

MIT License. See [LICENSE](LICENSE) for details.
