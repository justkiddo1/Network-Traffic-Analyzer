from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass,field

from netanal.models import PacketRecord

@dataclass
class Summary:
    packets: int = 0
    bytes: int = 0
    first_ts: float | None = None
    last_ts: float | None = None
    by_proto: Counter[str] = field(default_factory=Counter) # số gói theo giao thức
    bytes_by_src: Counter[str] = field(default_factory=Counter) # byte gửi đi theo IP nguồn
    bytes_by_bucket: Counter[int] = field(default_factory=Counter) # byte theo khoảng thời gian

    @property
    def duration(self) -> float:
        if self.first_ts is None or self.last_ts is None:
            return 0.0
        return self.last_ts - self.first_ts

    def top_talkers(self, n: int = 10) -> list[tuple[str, int]]:
        return self.bytes_by_src.most_common(n)

    def timeline(self) -> list[tuple[int,int]]:
        """[(mốc thời gian, byte)] theo thứ tự thời gian"""
        return sorted(self.bytes_by_bucket.items())

def summarize(records: Iterable[PacketRecord], bucket_seconds: int = 1) -> Summary:
    """Tính mọi thống kê trong một lượt đọc (records có thể là generator)."""
    s = Summary()
    for r in records:
        s.packets += 1
        s.bytes += r.length
        if s.first_ts is None:
            s.first_ts = r.ts
        s.last_ts = r.ts
        s.by_proto[r.proto] += 1
        s.bytes_by_src[r.src] += r.length
        s.bytes_by_bucket[int(r.ts // bucket_seconds) * bucket_seconds] += r.length
    return s