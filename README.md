# netanal-lab

A small Python tool that reads a packet capture (`.pcap` / `.pcapng`), summarises the traffic and detects **port scans** (TCP SYN, FIN, NULL, Xmas and UDP). Results can be printed to the console or exported as JSON / NDJSON for a SIEM.

Built as a learning project for a SOC analyst path.

> Offline analysis only. The tool reads capture files; it does not sniff live traffic.

## What it does

- Reads a capture packet by packet with [Scapy](https://scapy.net/) (one pass, so large files do not have to fit in memory).
- Prints packet and byte totals, duration, protocol mix and top talkers by bytes sent.
- Detects fast and slow port scans, and labels the scan type.
- Exports a JSON report or one-alert-per-line NDJSON.
- Skips malformed packets and logs how many were skipped.

## Setup

Requires Python 3.11 or newer (developed on 3.13.3).

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -e ".[dev]"
```

On Linux/macOS, activate with `source .venv/bin/activate`.

## Usage

```powershell
netanal data\capture.pcap                  # statistics only
netanal --detect data\capture.pcap         # statistics + port-scan alerts
netanal -f json   -o out\report.json   data\capture.pcap
netanal -f ndjson -o out\alerts.ndjson data\capture.pcap
```

`-f json` and `-f ndjson` run the detector automatically. Without `-o` they print to stdout.

| Option | Default | Meaning |
|---|---|---|
| `--limit N` | all | read only the first N IP packets |
| `--fast-targets` | 100 | burst rule: distinct targets within the window |
| `--fast-window` | 60 | burst rule: sliding window in seconds |
| `--slow-targets` | 100 | cumulative rule: distinct targets over the whole capture |
| `--sample-size` | 20 | sample targets kept per alert |
| `-v`, `--verbose` | off | INFO logging |

Run the tests with `pytest`.

## Detection rules

A *target* is a unique `(destination IP, destination port)` pair, so the rules cover both vertical and horizontal scans.

| Scan type | Counted as a probe |
|---|---|
| `syn` | TCP with SYN set and ACK clear |
| `fin` | TCP with only FIN set |
| `null` | TCP with no flags |
| `xmas` | TCP with FIN, PSH and URG, without SYN or ACK |
| `udp` | non-DNS UDP that is not a reply to an earlier packet |

A source using more than one type is labelled `mixed`.

| Rule | Severity | Fires when |
|---|---|---|
| `port_scan_burst` | high | a source reaches `fast_targets` distinct targets within `fast_window` seconds |
| `port_scan_cumulative` | medium | a source reaches `slow_targets` distinct targets over the whole capture and did not trigger the burst rule |

Each source produces at most one alert, mapped to MITRE ATT&CK T1595 (Active Scanning).

## Output format

JSON report: `source_file`, `summary`, `alerts_total`, `alerts_by_rule`, `alerts[]`.

NDJSON has one alert per line:

| Field | Meaning |
|---|---|
| `rule_id`, `severity` | rule that fired and its severity |
| `src_ip` | scanning source |
| `first_seen`, `last_seen` | first and last probe, ISO 8601 UTC |
| `duration_seconds` | `last_seen - first_seen` |
| `distinct_targets` | unique `(dst_ip, dst_port)` pairs |
| `probe_count` | probe packets sent |
| `scan_type` | `syn`, `fin`, `null`, `xmas`, `udp` or `mixed` |
| `sample_targets` | first distinct targets, as `ip:port` |
| `mitre_technique` | `T1595` |
| `source_file` | capture file (NDJSON only) |

## Results on the sample capture

A 7-day capture (604,798.8 s) with 659,276 IP packets and 50,656,662 bytes. The current version raises **230 alerts**: 6 burst (high) and 224 cumulative (medium).

| High-severity source | Targets | Probes | Scan type |
|---|---|---|---|
| 45.151.183.179 | 17,712 | 17,751 | syn |
| 104.237.151.205 | 1,494 | 2,006 | syn |
| 185.199.92.28 | 275 | 275 | udp |
| 192.53.121.87 | 157 | 175 | mixed |
| 8.134.188.217 | 141 | 195 | mixed |
| 8.148.234.98 | 133 | 352 | mixed |

Two adjacent networks stand out: `85.217.149.0/24` (55 alerted sources) and `85.217.140.0/24` (41 sources).

## Validation

These checks against Wireshark were done with the earlier SYN-only version:

- Total IP packets: 659,276 in both.
- SYN-without-ACK packets sent to the monitored server: 271,118 in both.
- Per-source SYN counts for three alerted sources matched.

The UDP and mixed-type alerts have not been cross-checked in Wireshark yet.

The threshold of 100 is a policy choice about how many alerts an analyst can review, based on the SYN-only distribution of ports per source.

## Project layout

```
src/netanal/     models, reader, stats, portscan, report, command line
tests/           pytest suite
tools/           explore_syn.py, per-source SYN survey used to choose thresholds
data/            capture files (git-ignored)
```

## Limitations

- IPv4 only.
- UDP reply filtering assumes the request appears in the capture before the reply.
- Alerts do not say whether a probed port was open or closed.
- The sliding window assumes packets are in timestamp order.
- Thresholds were chosen from one capture.

## Roadmap

- Open/closed port classification.
- DNS anomaly and beaconing detectors.
- SIEM dashboard fed by the NDJSON output.

## Data

Capture files are not committed. The development sample is from [malware-traffic-analysis.net](https://www.malware-traffic-analysis.net/). Capture files can contain malicious traffic: analyse them in a virtual machine.