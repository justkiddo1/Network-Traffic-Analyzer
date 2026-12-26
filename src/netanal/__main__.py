import argparse
import logging
import sys
from collections import Counter
from itertools import islice
from pathlib import Path

from netanal.portscan import PortScanDetector, group_by_subnet24, PortScanConfig
from netanal.reader import iter_records
from netanal.report import render_json, render_ndjson
from netanal.stats import summarize


def tap(records, detector):
    """Cho detector xem từng gói khi nó đi qua, để chỉ phải đọc file một lần."""
    for r in records:
        detector.feed(r)
        yield r


def print_alert(a) -> None:
    hours = (a.last_ts - a.first_ts) / 3600
    samples = ", ".join(a.sample_targets[:5])
    if len(a.sample_targets) > 5:
        samples += ", ..."
    print(
        f"  {a.rule_id:22s} {a.src:16s} "
        f"{a.distinct_targets:6d} targets  {a.probe_count:6d} probes  "
        f"{hours:7.2f} h  {a.severity:6s}  [{a.scan_type}]"
    )
    if samples:
        print(f"     samples: {samples}")


def print_console(s, alerts, detect: bool) -> None:
    print(f"{s.packets} IP packets, {s.bytes} bytes, {s.duration:.1f}s")
    print("Protocols:")
    for proto, count in s.by_proto.most_common():
        print(f"  {proto:6s} {count}")
    print("Top talkers (bytes sent):")
    for ip, size in s.top_talkers(5):
        print(f"  {ip:16s} {size}")
    if not detect:
        return

    high = [a for a in alerts if a.severity == "high"]
    rest = [a for a in alerts if a.severity != "high"]
    print(f"Port scan alerts: {dict(Counter(a.rule_id for a in alerts))}")
    print("High severity (all):")
    for a in high:
        print_alert(a)
    print("Other severity (closest to threshold, up to 8):")
    for a in rest[-8:]:        # alerts đã xếp giảm dần theo số đích
        print_alert(a)
    print("Subnets /24 with >= 2 alerted sources:")
    for subnet, n in group_by_subnet24(alerts):
        if n >= 2:
            print(f"  {subnet:18s} {n} sources")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="netanal",
        description="Offline pcap analyser with port-scan detection",
    )
    ap.add_argument("pcap", help="path to .pcap / .pcapng file")
    ap.add_argument("--limit", type=int, help="only read the first N IP packets")
    ap.add_argument("--detect", action="store_true", help="run port-scan detector (console mode)")
    ap.add_argument("-f", "--format", choices=["console", "json", "ndjson"], default="console",
                    help="json and ndjson automatically run the detector")
    ap.add_argument("-o", "--output", help="write json/ndjson to file instead of stdout")

    # --- MỚI: threshold configurable từ CLI ---
    ap.add_argument(
        "--fast-targets", type=int, default=100,
        help="burst rule: min distinct targets in window (default 100)",
    )
    ap.add_argument(
        "--fast-window", type=float, default=60.0,
        help="burst rule: sliding window in seconds (default 60)",
    )
    ap.add_argument(
        "--slow-targets", type=int, default=100,
        help="cumulative rule: min distinct targets over whole capture (default 100)",
    )
    ap.add_argument(
        "--sample-size", type=int, default=20,
        help="max sample targets kept per alert (default 20)",
    )
    ap.add_argument(
        "-v", "--verbose", action="store_true",
        help="enable INFO logging",
    )

    args = ap.parse_args(argv)

    if args.verbose:
        logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")

    if args.output and args.format == "console":
        ap.error("-o only valid with -f json or -f ndjson")

    path = Path(args.pcap)
    if not path.is_file():
        print(f"Error: file does not exist: {path}", file=sys.stderr)
        return 2

    detect = args.detect or args.format != "console"
    records = iter_records(path)
    if args.limit:
        records = islice(records, args.limit)

    # build config từ CLI args
    config = PortScanConfig(
        fast_targets=args.fast_targets,
        fast_window=args.fast_window,
        slow_targets=args.slow_targets,
        sample_size=args.sample_size,
    )
    detector = PortScanDetector(config) if detect else None
    if detector:
        records = tap(records, detector)

    s = summarize(records)
    alerts = detector.finish() if detector else []

    if args.format == "console":
        print_console(s, alerts, detect)
        return 0

    if args.format == "json":
        text = render_json(s, alerts, str(path))
    else:
        text = render_ndjson(alerts, str(path))
    text = text + "\n" if text else ""

    if args.output:
        out = Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
        print(f"Wrote {len(alerts)} alert(s) to {out}", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
