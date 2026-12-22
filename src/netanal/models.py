from dataclasses import dataclass


@dataclass(frozen=True)
class PacketRecord:
    """Lightweight packet summary used for stats and detectors."""
    ts: float  # epoch seconds
    src: str
    dst: str
    proto: str  # "TCP" | "UDP" | "DNS" | "ICMP" | "OTHER"
    length: int
    sport: int | None = None
    dport: int | None = None
    tcp_flags: str = ""  # e.g. "S", "SA", "A", "R", "F"
    dns_query: str | None = None


@dataclass(frozen=True)
class Alert:
    rule_id: str
    src: str
    first_ts: float
    last_ts: float
    distinct_targets: int  # unique (dst_ip, dst_port) pairs
    syn_count: int
    severity: str
    mitre: str = "T1595"
    # --- enrichment ---
    distinct_dsts: int = 0  # unique destination IPs
    top_ports: tuple[tuple[int, int], ...] = ()  # ((port, count), ...) up to 5
    top_dsts: tuple[tuple[str, int], ...] = ()  # ((ip, count), ...) up to 3
    open_count: int = 0  # targets that replied with SYN-ACK
    closed_count: int = 0  # targets that replied with RST
    unknown_count: int = 0  # targets with no reply observed
