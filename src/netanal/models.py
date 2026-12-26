from dataclasses import dataclass, field

@dataclass(frozen=True)
class PacketRecord:
    """Một gói tin đã rút gọn, đủ cho thống kê và detector."""
    ts:float # thời điểm (epoch giây)
    src: str
    dst: str
    proto: str # "TCP" | "UDP" | "DNS" | "ICMP" | "OTHER"
    length: int
    sport: int | None = None
    dport: int | None = None
    tcp_flags: str = "" # ví dụ "S", "SA", "A"
    dns_query: str | None = None

@dataclass(frozen=True)
class Alert:
    rule_id: str
    src: str
    first_ts: float
    last_ts: float
    distinct_targets: int
    probe_count: int
    severity: str
    mitre: str = "T1595"
    sample_targets: tuple[str, ...] = field(default_factory=tuple) # Mẫu các target đã quét (tối đa ~20) để analyst xem ngay trong alert
    scan_type: str = "syn" # Loại scan phát hiện được: "syn" | "fin" | "null" | "xmas" | "udp" | "mixed"
