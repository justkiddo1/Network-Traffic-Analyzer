"""Khảo sát SYN theo nguồn để chọn ngưỡng cho detector port scan.

Chạy: python tools\explore_syn.py data\<file>.pcap 203.161.44.208
"""
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from netanal.reader import iter_records # noqa: E402

def is_syn_only(flags: str) -> bool:
    # tương đương filter Wireshark: tcp.flags.syn  == 1 && tcp.flags.ack == 0
    return "S" in flags and "A" not in flags

def main() -> int:
    if len(sys.argv) != 3:
        print("usage: python tools/explore_syn.py <file.pcap> <target_ip>", file=sys.stderr)
        return 2
    pcap, target = Path(sys.argv[1]), sys.argv[2]

    syn_count: Counter[str] = Counter() # số SYN theo nguồn
    ports: dict[str, set[int]] = defaultdict(set) # cổng đích khác nhau theo nguồn
    span: dict[str, list[float]] = {}
    for r in iter_records(pcap):
        if r.dst == target and r.proto == "TCP" and is_syn_only(r.tcp_flags):
            syn_count[r.src] += 1
            ports[r.src].add(r.dport)
            t = span.setdefault(r.src, [r.ts, r.ts])
            t[1] = r.ts

    total = sum(syn_count.values())
    print(f"SYN-only toi {target}: {total} goi tu {len(syn_count)} nguon")

    buckets = [(1,1), (2,5), (6,20), (21,100), (101,1000), (1001, 10**9)]
    print("So cong dich khac nhau / nguon:")
    for lo, hi in buckets:
        n = sum(1 for p in ports.values() if lo <= len(p) <= hi)
        label = f"{lo}" if lo == hi else (f"{lo}-{hi}" if hi < 10**9 else f">={lo}")
        print(f"{label:>9s}: {n} nguon")

    print("Top 15 nguon theo so cong khacs nhau:")
    ranked = sorted(ports.items(), key=lambda kv: len(kv[1]), reverse=True)[:15]
    for ip, p in ranked:
        hours = (span[ip][1] - span[ip][0]) / 3600
        print(f" {ip:16s} {len(p):6d} cong, {syn_count[ip]:6d} SYN, keo dai {hours:7.2f} gio")
    return 0

if __name__ == "__main__":
    sys.exit(main())
