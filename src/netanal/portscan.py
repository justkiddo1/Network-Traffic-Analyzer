from collections import Counter, deque
from collections.abc import Iterable
from dataclasses import dataclass

from netanal.models import Alert, PacketRecord

Target = tuple[str,int] # (IP đích, cổng đích)

@dataclass(frozen=True)
class PortScanConfig:
    fast_targets: int = 100 # từ N đích khác nhau
    fast_window: float = 60.0 # ... trong vòng W giây => quét nhanh
    slow_targets: int = 100 # từ N đích khác nhau trong cả file => quét chậm 

def is_syn_only(flags: str) -> bool:
    return "S" in flags and "A" not in flags


class _SourceState:
    __slots__ = ("syn_count", "targets", "first_ts", "last_ts", "recent", "recent_counts", "fast")

    def __init__(self, ts: float) -> None:
        self.syn_count = 0
        self.targets: set[Target] = set()
        self.first_ts = ts
        self.last_ts = ts
        self.recent: deque[tuple[float, Target]] = deque()
        self.recent_counts: Counter[Target] = Counter()
        self.fast = False

class PortScanDetector:
    """Nhận từng gói qua feed(), lấy kết quả bằng finish(). Chỉ cần đọc file một lần."""
    def __init__(self,config: PortScanConfig | None = None) -> None:
        self.config = config or PortScanConfig()
        self._sources: dict[str, _SourceState] = {}

    def feed(self, r: PacketRecord) -> None:
        if r.proto != "TCP" or r.dport is None or not is_syn_only(r.tcp_flags):
            return
        st = self._sources.get(r.src)
        if st is None:
            st = self._sources[r.src] = _SourceState(r.ts)

        target = (r.dst, r.dport)
        st.syn_count += 1
        st.targets.add(target)
        st.last_ts = r.ts

        # cửa sổ trượt: chỉ giữ các SYN trong fast_window giây gần nhất
        st.recent.append((r.ts, target))
        st.recent_counts[target] += 1
        while r.ts - st.recent[0][0] > self.config.fast_window:
            _, old = st.recent.popleft()
            st.recent_counts[old] -= 1
            if st.recent_counts[old] == 0:
                del st.recent_counts[old]
        if len(st.recent_counts) >= self.config.fast_targets:
            st.fast = True

    def finish(self) -> list[Alert]:
        alerts = []
        for src, st in self._sources.items():
            if st.fast:
                rule, severity = "port_scan_burst", "high"
            elif len(st.targets) >= self.config.slow_targets:
                rule, severity = "port_scan_cumulative", "medium"
            else:
                continue
            alerts.append(Alert(
                rule_id=rule, src=src, first_ts=st.first_ts, last_ts=st.last_ts,
                distinct_targets=len(st.targets), syn_count=st.syn_count,
                severity=severity
            )) 
        alerts.sort(key=lambda a: a.distinct_targets, reverse=True)
        return alerts

def detect_port_scans(records: Iterable[PacketRecord], config: PortScanConfig | None = None) -> list[Alert]:
    det = PortScanDetector(config)
    for r in records:
        det.feed(r)
    return det.finish()

def group_by_subnet24(alerts: list[Alert]) -> list[tuple[str, int]]:
    """Đếm số nguồn bị báo động theo mạng /24, nhiều nhất trước."""
    counts = Counter(".".join(a.src.split(".")[:3]) + ".0/24" for a in alerts)
    return counts.most_common()



    