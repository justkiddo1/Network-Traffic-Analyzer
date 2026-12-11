# netanal-lab

A small Python tool that reads a packet capture (`.pcap`), summarises the traffic and detects **TCP port scans**. Results can be printed to the console or exported as JSON / NDJSON so they can be fed into a SIEM.

It was built as a learning project for a SOC analyst path and validated against a real 7-day capture (659,276 packets) by cross-checking its numbers in Wireshark.

> Offline analysis only. The tool reads capture files; it does not sniff live traffic.

## What it does

- Reads a `.pcap` file packet by packet with [Scapy](https://scapy.net/) (streaming, one pass, so large files do not have to fit in memory).
- Prints summary statistics: packet and byte totals, duration, protocol mix, top talkers by bytes sent.
- Detects port scans with two rules (see [Detection rules](#detection-rules)).
- Exports a JSON report or one-alert-per-line NDJSON.
- Skips malformed packets instead of crashing, and logs how many were skipped.

## Setup

Requires Python 3.13 (developed on 3.13.3).

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install scapy pytest
```

On Linux/macOS, activate with `source .venv/bin/activate`.

## Usage

The package lives in `src/`, so put it on the path first.

```powershell
$env:PYTHONPATH = "src"          # bash: export PYTHONPATH=src
```

```powershell
python -m netanal data\capture.pcap                       # statistics only
python -m netanal --detect data\capture.pcap              # statistics + port-scan alerts
python -m netanal --limit 200000 data\capture.pcap        # read only the first 200,000 IP packets
python -m netanal -f json   -o out\report.json   data\capture.pcap
python -m netanal -f ndjson -o out\alerts.ndjson data\capture.pcap
```

`-f json` and `-f ndjson` run the detector automatically. Without `-o` they print to stdout. `-o` is only valid with `json` or `ndjson`.

Run the tests with `pytest`.

### Example output

From the 7-day sample capture (statistics):

```
659276 IP packets, 50656662 bytes, 604798.8s
Protocols:
  TCP    640252
  ICMP   12440
  UDP    6232
  DNS    301
  OTHER  51
Top talkers (bytes sent):
  203.161.44.208   24240480
  45.151.183.179   1313748
  20.84.20.158     542798
  72.144.72.14     542534
  104.237.151.205  389328
```

Alerts of the high-severity rule on the same capture:

```
port_scan_burst  45.151.183.179   17712 targets  17751 SYN    0.01 h  high
port_scan_burst  104.237.151.205   1494 targets   2006 SYN    0.03 h  high
port_scan_burst  192.53.121.87      126 targets    126 SYN    0.01 h  high
```

## Detection rules

Only TCP packets with the SYN flag set and ACK clear are counted (the first packet of a connection attempt). A *target* is a unique `(destination IP, destination port)` pair, so one rule covers both vertical scans (many ports on one host) and horizontal scans (one port on many hosts).

| Rule | Severity | Fires when |
|---|---|---|
| `port_scan_burst` | high | a source reaches at least 100 distinct targets within a 60-second sliding window |
| `port_scan_cumulative` | medium | a source reaches at least 100 distinct targets over the whole capture (and did not trigger the burst rule) |

Each source produces at most one alert. Both alerts are mapped to MITRE ATT&CK T1595 (Active Scanning). Thresholds are configurable through `PortScanConfig`.

### Why two rules

On the sample capture, 16,927 sources sent SYN packets to the monitored server. The number of distinct destination ports per source looks like this:

| Distinct ports per source | Sources |
|---|---|
| 1 | 7,901 |
| 2-5 | 6,479 |
| 6-20 | 1,639 |
| 21-100 | 682 |
| 101-1000 | 157 |
| more than 1000 | 69 |

The distribution has a long tail: 85% of sources touch at most 5 ports, while a few touch thousands. Many of the heavy sources scan slowly, one SYN every few minutes over the full week (167-168 hours). A "N ports in 60 seconds" rule alone would catch only the fast scanners, so the cumulative rule exists for the slow ones.

### Why the threshold is 100

The histogram has no natural gap, so the threshold is a policy choice about how many alerts an analyst should review. On this capture:

| Threshold (distinct ports) | Sources flagged |
|---|---|
| more than 5 | 2,547 |
| more than 20 | 908 |
| 100 or more | 226 |

100 was kept because reviewing 226 alerts is realistic. The eight sources just above the line (102-109 targets) look like the larger slow-scanning group, so the cut-off is a trade-off, not a clean separation.

## Validation

Numbers produced by the tool on the sample capture were compared with Wireshark:

- Total IP packets: 659,276 in both. Duration is about 7 days (604,798.8 s), matching the capture's name.
- SYN-without-ACK packets sent to the monitored server: 271,118 in both (Wireshark filter `ip.dst == 203.161.44.208 && tcp.flags.syn == 1 && tcp.flags.ack == 0`).
- Top talker by bytes: 24,240,480 bytes for `203.161.44.208`, shown as 24 MB in Wireshark's Endpoints window. The same IP is the monitored web server (it answers on port 80 and its MAC address matches the capture host), so it being the top talker is expected.
- Per-source SYN counts for three alerted sources were confirmed with Wireshark filters of the form `ip.src == <IP> && tcp.flags.syn == 1 && tcp.flags.ack == 0`: `104.237.151.205` (2,006), `192.53.121.87` (126), `39.100.85.255` (108).
- The tool's alert counts match the histogram above: 3 burst + 223 cumulative = 226.

A real-data bug was found this way: some UDP packets to port 53 are not valid DNS, and parsing them crashed the first version of the reader. The reader now returns no DNS name for such packets and skips unparsable ones with a warning. Regression tests cover both cases.

### Observations on the sample capture

- 226 sources triggered an alert. 96 of them sit in two adjacent networks, `85.217.149.0/24` (55 sources) and `85.217.140.0/24` (41 sources). The top sources in these networks scan at a very low rate (one SYN every few minutes for the whole week), and the SYN packets inspected in Wireshark share the same TCP options. This is consistent with one scan spread over many IP addresses. That is a hypothesis; ownership of these networks was not checked.
- The fastest scanner sent 17,751 SYN packets to 17,712 ports in under a minute.

## Output format

JSON report (`-f json`):

```
source_file, summary{packets, bytes, duration_seconds, protocols, top_talkers[]},
alerts_total, alerts_by_rule{}, alerts[]
```

NDJSON (`-f ndjson`) has one alert object per line. Alert fields:

| Field | Meaning |
|---|---|
| `rule_id` | `port_scan_burst` or `port_scan_cumulative` |
| `severity` | `high` or `medium` |
| `src_ip` | scanning source |
| `first_seen`, `last_seen` | first and last SYN of the source, ISO 8601 in UTC |
| `duration_seconds` | `last_seen - first_seen` |
| `distinct_targets` | unique `(dst_ip, dst_port)` pairs |
| `syn_count` | SYN-without-ACK packets sent |
| `mitre_technique` | `T1595` |
| `source_file` | capture the alert came from (NDJSON only; in the JSON report it is at the top level) |

## Project layout

```
netanal-lab/
├── src/netanal/
│   ├── models.py      # PacketRecord, Alert
│   ├── reader.py      # pcap -> stream of PacketRecord (Scapy)
│   ├── stats.py       # totals, protocol mix, top talkers
│   ├── portscan.py    # port-scan detector (burst + cumulative)
│   ├── report.py      # JSON / NDJSON output
│   └── __main__.py    # command line
├── tests/
├── tools/
│   └── explore_syn.py # per-source SYN survey used to choose the thresholds
├── data/              # capture files (git-ignored)
└── pytest.ini
```

## Limitations

- Only SYN scans are detected. FIN, NULL, Xmas and UDP scans are not.
- IPv4 only. Packets without an IPv4 header are ignored.
- Alerts do not yet include the scanned host (`dst_ip`), and the tool does not tell closed-port probes (RST reply) apart from probes that found an open port (SYN-ACK reply).
- The sliding window assumes packets are in timestamp order, which is normal for capture files.
- Thresholds were chosen from one capture. Other networks will have different background noise.
- The MITRE ATT&CK mapping is a single technique for both rules.

## Roadmap

- Add the target host and open/closed classification to alerts.
- DNS anomaly and beaconing detectors.
- Feed the NDJSON output into a SIEM dashboard.
- Optional live capture.

## Data

Capture files are not committed. The sample used for development is `[add the source / download link of the pcap here]`. Capture files can contain malicious traffic: open them in a virtual machine or in Wireshark only.
