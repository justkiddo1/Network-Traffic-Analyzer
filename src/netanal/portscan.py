from collections import Counter, deque
from collections.abc import Iterable
from dataclasses import dataclass

from netanal.models import Alert, PacketRecord

Target = tuple[str,int] # (IP đích, cổng đích)

# Số target mẫu tối đa đưa vào alert
_DEFAULT_SAMPLE_SIZE = 20

@dataclass(frozen=True)
class PortScanConfig:
    fast_targets: int = 100 # từ N đích khác nhau
    fast_window: float = 60.0 # ... trong vòng W giây => quét nhanh
    slow_targets: int = 100 # từ N đích khác nhau trong cả file => quét chậm 
    sample_size: int = _DEFAULT_SAMPLE_SIZE # số target mẫu trong alert
    # Bật/tắt từng loại scan (mặc định bật hết)
    detect_syn: bool = True
    detect_fin: bool = True
    detect_null: bool = True
    detect_xmas: bool = True
    detect_udp: bool = True

# Helpers nhận diện loại scan từ TCP flags / proto

def is_syn_only(flags: str) -> bool:
    """SYN set, ACK clear (classic SYN scan)."""
    return "S" in flags and "A" not in flags

def is_fin_only(flags: str) -> bool:
    """Chỉ FIN, không SYN/ACK/RST/PSH/URG → FIN scan."""
    f = set(flags.upper())
    return f == {"F"}

def is_null_scan(flags: str) -> bool:
    """Không flag nào → NULL scan."""
    return flags.strip() == "" or flags.upper() in ("0", "NONE")

def is_xmas_scan(flags: str) -> bool:
    """FIN + PSH + URG (không SYN/ACK) → Xmas scan."""
    f = set(flags.upper())
    return {"F", "P", "U"}.issubset(f) and "S" not in f and "A" not in f

def classify_scan(r: PacketRecord) -> str | None:
    """
    Trả về loại scan nếu gói này là probe đáng nghi, ngược lại None.
    Ưu tiên: syn > fin > xmas > null > udp.
    """
    if r.proto == "TCP" and r.dport is not None:
        flags = r.tcp_flags or ""
        if is_syn_only(flags):
            return "syn"
        if is_fin_only(flags):
            return "fin"
        if is_xmas_scan(flags):
            return "xmas"
        if is_null_scan(flags):
            return "null"
    elif r.proto == "UDP" and r.dport is not None:
        # UDP scan: nhiều cổng UDP khác nhau (logic đếm nằm ở detector)
        return "udp"
    return None

# State per source
class _SourceState:
    __slots__ = ("probe_count", "targets", "first_ts", "last_ts", "recent", "recent_counts", "fast", "scan_types", "sample")

    def __init__(self, ts: float) -> None:
        self.probe_count = 0
        self.targets: set[Target] = set()
        self.first_ts = ts
        self.last_ts = ts
        self.recent: deque[tuple[float, Target]] = deque()
        self.recent_counts: Counter[Target] = Counter()
        self.fast = False
        self.scan_types: set[str] = set()
        self.sample: list[str] = [] # "dst:port" strings, giữ thứ tự

class PortScanDetector:
    """Nhận từng gói qua feed(), lấy kết quả bằng finish(). Chỉ cần đọc file một lần."""
    def __init__(self,config: PortScanConfig | None = None) -> None:
        self.config = config or PortScanConfig()
        self._sources: dict[str, _SourceState] = {}
        self._udp_seen: set = set()

    def _should_count(self, scan_type: str) -> bool:
        cfg = self.config
        return {
            "syn": cfg.detect_syn,
            "fin": cfg.detect_fin,
            "null": cfg.detect_null,
            "xmas": cfg.detect_xmas,
            "udp": cfg.detect_udp,
        }.get(scan_type, False)

    def feed(self, r: PacketRecord) -> None:
        if r.proto == "UDP":
            if(r.dst, r.dport, r.src, r.sport) in self._udp_seen:
                return # gói trả lời
        self._udp_seen.add((r.src, r.sport, r.dst, r.dport))
        scan_type = classify_scan(r)
        if scan_type is None or not self._should_count(scan_type):
            return
        if r.dport is None:
            return
        
        st = self._sources.get(r.src)
        if st is None:
            st = self._sources[r.src] = _SourceState(r.ts)

        target: Target = (r.dst, r.dport)
        st.probe_count += 1
        st.targets.add(target)
        st.last_ts = r.ts
        st.scan_types.add(scan_type)

        # Giữ sample (tối đa sample_size, unique theo thứ tự xuất hiện)
        label = f"{r.dst}:{r.dport}"
        if label not in st.sample and len(st.sample) < self.config.sample_size:
            st.sample.append(label)

        # cửa sổ trượt: chỉ giữ probe trong fast_window giây gần nhất
        st.recent.append((r.ts, target))
        st.recent_counts[target] += 1
        while st.recent and r.ts - st.recent[0][0] > self.config.fast_window:
            _, old = st.recent.popleft()
            st.recent_counts[old] -= 1
            if st.recent_counts[old] == 0:
                del st.recent_counts[old]
        if len(st.recent_counts) >= self.config.fast_targets:
            st.fast = True

    def finish(self) -> list[Alert]:
        alerts: list[Alert] = []
        for src, st in self._sources.items():
            if st.fast:
                rule, severity = "port_scan_burst", "high"
            elif len(st.targets) >= self.config.slow_targets:
                rule, severity = "port_scan_cumulative", "medium"
            else:
                continue

            # Xác định scan_type tổng hợp
            types = st.scan_types
            if len(types) == 1:
                scan_type = next(iter(types))
            else:
                scan_type = "mixed"

            alerts.append(Alert(
                rule_id=rule, src=src, first_ts=st.first_ts, last_ts=st.last_ts,
                distinct_targets=len(st.targets), probe_count=st.probe_count,
                severity=severity, sample_targets=tuple(st.sample), scan_type= scan_type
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



    