import argparse
import sys
from collections import Counter
from itertools import islice
from pathlib import Path

from netanal.portscan import PortScanDetector, group_by_subnet24
from netanal.reader import iter_records
from netanal.report import render_json, render_ndjson
from netanal.stats import summarize


def tap(records, detector):
    """Let the detector see every packet while still allowing a single pass."""
    for r in records:
        detector.feed(r)
        yield r


def print_alert(a) -> None:
    hours = (a.last_ts - a.first_ts) / 3600
    ports = ",".join(str(p) for p, _ in a.top_ports[:3]) or "-"
    dsts = ",".join(ip for ip, _ in a.top_dsts[:2]) or "-"
    print(
        f"  {a.rule_id:20s} {a.src:16s} "
        f"{a.distinct_targets:6d} targets  {a.syn_count:6d} SYN  "
        f"{hours:6.2f}h  {a.severity:6s}  "
        f"open={a.open_count} closed={a.closed_count} unknown={a.unknown_count}  "
        f"ports=[{ports}]  dsts=[{dsts}]"
    )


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
    print("Other severity (8 closest to threshold):")
    for a in rest[-8:]:
        print_alert(a)
    print("/24 networks with 2+ alerted sources:")
    for subnet, n in group_by_subnet24(alerts):
        if n >= 2:
            print(f"  {subnet:18s} {n} sources")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="netanal")
    ap.add_argument("pcap")
    ap.add_argument("--limit", type=int, help="read only the first N IP packets")
    ap.add_argument("--detect", action="store_true", help="run port-scan detector (console mode)")
    ap.add_argument(
        "-f", "--format",
        choices=["console", "json", "ndjson"],
        default="console",
        help="json and ndjson automatically run the detector",
    )
    ap.add_argument("-o", "--output", help="write json/ndjson to a file instead of stdout")
    args = ap.parse_args(argv)

    if args.output and args.format == "console":
        ap.error("-o is only valid with -f json or -f ndjson")

    path = Path(args.pcap)
    if not path.is_file():
        print(f"Error: file does not exist: {path}", file=sys.stderr)
        return 2

    detect = args.detect or args.format != "console"
    records = iter_records(path)
    if args.limit:
        records = islice(records, args.limit)
    detector = PortScanDetector() if detect else None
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
