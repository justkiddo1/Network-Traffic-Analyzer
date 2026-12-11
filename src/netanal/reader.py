import logging
from collections.abc import Iterator
from pathlib import Path

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.utils import PcapReader

from netanal.models import PacketRecord

logger = logging.getLogger(__name__)

def _dns_name(pkt) -> str | None:
    qd = pkt[DNS].qd
    if isinstance(qd, list):
        qd = qd[0] if qd else None
    if not isinstance(qd, DNSQR):
        return None
    name = qd.qname
    if isinstance(name, bytes):
        name = name.decode(errors="replace")
    return name.rstrip(".") or None

def packet_to_record(pkt) -> PacketRecord | None:
    """Đổi gói Scapy thành PacketRecord. Gói không có lớp IP thì bỏ qua."""
    if IP not in pkt:
        return None
    ip = pkt[IP]
    proto, sport, dport, flags, query = "OTHER", None, None, "", None

    if TCP in pkt:
        proto = "TCP"
        sport, dport = pkt[TCP].sport, pkt[TCP].dport
        flags = str(pkt[TCP].flags)
    elif UDP in pkt:
        proto = "UDP"
        sport, dport = pkt[UDP].sport, pkt[UDP].dport
        if DNS in pkt:
            proto = "DNS"
            query = _dns_name(pkt)
    elif ICMP in pkt:
        proto = "ICMP"

    return PacketRecord(
        ts=float(pkt.time), src=ip.src, dst=ip.dst, proto=proto,
        length=len(pkt), sport=sport, dport=dport,
        tcp_flags=flags, dns_query=query
    )

def iter_records(path: Path) -> Iterator[PacketRecord]:
    """Đọc pcap/pcapng từng gói một, không nạp cả file vào RAM"""
    skipped = 0
    with PcapReader(str(path)) as reader:
        for pkt in reader:
            try:
                rec = packet_to_record(pkt)
            except Exception:
            # Traffic độc hại thường có gói sai định dạng; không để nó làm sập phân tích.
                skipped += 1
                continue
            if rec is not None:
                yield rec
    if skipped:
        logger.warning("Skipped %d malformed packet(s) in %s", skipped, path)
