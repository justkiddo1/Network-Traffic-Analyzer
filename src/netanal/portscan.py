from collections import Counter, deque
from collections.abc import Iterable
from dataclasses import dataclass

from netanal.models import Alert, PacketRecord

Target = tuple[str, int]  # (dst_ip, dst_port)


@dataclass(frozen=True)
class PortScanConfig:
    fast_targets: int = 100  # N distinct targets
    fast_window: float = 60.0  # ... within W seconds => burst
    slow_targets: int = 100  # N distinct targets over whole capture => slow


def is_syn_only(flags: str) -> bool:
    return "S" in flags and "A" not in flags


def is_syn_ack(flags: str) -> bool:
    return "S" in flags and "A" in flags


def is_rst(flags: str) -> bool:
    return "R" in flags


class _SourceState:
    __slots__ = (
        "syn_count", "targets", "first_ts", "last_ts",
        "recent", "recent_counts", "fast",
        "port_counts", "dst_counts",
        "pending", "open", "closed",
    )

    def __init__(self, ts: float) -> None:
        self.syn_count = 0
        self.targets: set[Target] = set()
        self.first_ts = ts
        self.last_ts = ts
        self.recent: deque[tuple[float, Target]] = deque()
        self.recent_counts: Counter[Target] = Counter()
        self.fast = False
        # enrichment
        self.port_counts: Counter[int] = Counter()
        self.dst_counts: Counter[str] = Counter()
        # open/closed tracking: target -> status ("open"|"closed")
        self.pending: set[Target] = set()
        self.open: set[Target] = set()
        self.closed: set[Target] = set()


class PortScanDetector:
    """Feed packets one-by-one; call finish() for alerts. Single pass over the pcap."""

    def __init__(self, config: PortScanConfig | None = None) -> None:
        self.config = config or PortScanConfig()
        self._sources: dict[str, _SourceState] = {}

    def _get_or_create(self, src: str, ts: float) -> _SourceState:
        st = self._sources.get(src)
        if st is None:
            st = self._sources[src] = _SourceState(ts)
        return st

    def feed(self, r: PacketRecord) -> None:
        if r.proto != "TCP" or r.sport is None or r.dport is None:
            return

        # --- outbound SYN from a scanner ---
        if is_syn_only(r.tcp_flags):
            st = self._get_or_create(r.src, r.ts)
            target = (r.dst, r.dport)
            st.syn_count += 1
            st.targets.add(target)
            st.last_ts = r.ts
            st.port_counts[r.dport] += 1
            st.dst_counts[r.dst] += 1
            if target not in st.open and target not in st.closed:
                st.pending.add(target)

            # sliding window for burst detection
            st.recent.append((r.ts, target))
            st.recent_counts[target] += 1
            while r.ts - st.recent[0][0] > self.config.fast_window:
                _, old = st.recent.popleft()
                st.recent_counts[old] -= 1
                if st.recent_counts[old] == 0:
                    del st.recent_counts[old]
            if len(st.recent_counts) >= self.config.fast_targets:
                st.fast = True
            return

        # --- inbound replies (SYN-ACK / RST) from target back to scanner ---
        # reply packet: src=target_ip, sport=scanned_port, dst=scanner_ip
        scanner_ip = r.dst
        st = self._sources.get(scanner_ip)
        if st is None:
            return

        target = (r.src, r.sport)  # the original (dst_ip, dst_port) of the probe
        if target not in st.targets:
            return

        if is_syn_ack(r.tcp_flags):
            st.open.add(target)
            st.pending.discard(target)
            st.closed.discard(target)
        elif is_rst(r.tcp_flags):
            # only mark closed if we have not already seen an open reply
            if target not in st.open:
                st.closed.add(target)
                st.pending.discard(target)

    def finish(self) -> list[Alert]:
        alerts = []
        for src, st in self._sources.items():
            if st.fast:
                rule, severity = "port_scan_burst", "high"
            elif len(st.targets) >= self.config.slow_targets:
                rule, severity = "port_scan_cumulative", "medium"
            else:
                continue

            open_n = len(st.open)
            closed_n = len(st.closed)
            unknown_n = len(st.targets) - open_n - closed_n

            alerts.append(Alert(
                rule_id=rule,
                src=src,
                first_ts=st.first_ts,
                last_ts=st.last_ts,
                distinct_targets=len(st.targets),
                syn_count=st.syn_count,
                severity=severity,
                distinct_dsts=len(st.dst_counts),
                top_ports=tuple(st.port_counts.most_common(5)),
                top_dsts=tuple(st.dst_counts.most_common(3)),
                open_count=open_n,
                closed_count=closed_n,
                unknown_count=max(0, unknown_n),
            ))
        alerts.sort(key=lambda a: a.distinct_targets, reverse=True)
        return alerts


def detect_port_scans(
    records: Iterable[PacketRecord],
    config: PortScanConfig | None = None,
) -> list[Alert]:
    det = PortScanDetector(config)
    for r in records:
        det.feed(r)
    return det.finish()


def group_by_subnet24(alerts: list[Alert]) -> list[tuple[str, int]]:
    """Count alerted sources per /24, highest first."""
    counts = Counter(".".join(a.src.split(".")[:3]) + ".0/24" for a in alerts)
    return counts.most_common()
