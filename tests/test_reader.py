from scapy.all import ARP, DNS, DNSQR, IP, TCP, UDP, Raw
from tests.helpers import MAC_A, eth, make_pcap

from netanal.reader import iter_records, _dns_name


def test_tcp_syn_fields(tmp_path):
    pkt = eth() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=40000, dport=80, flags="S")
    recs = list(iter_records(make_pcap(tmp_path, [pkt])))
    assert len(recs) == 1
    r = recs[0]
    assert (r.src, r.dst, r.proto) == ("10.0.0.1", "10.0.0.2", "TCP")
    assert (r.sport, r.dport, r.tcp_flags) == (40000, 80, "S")


def test_dns_query_name(tmp_path):
    pkt = (
        eth() / IP(src="10.0.0.1", dst="8.8.8.8") / UDP(sport=5353, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="example.com"))
    )
    r = list(iter_records(make_pcap(tmp_path, [pkt])))[0]
    assert r.proto == "DNS"
    assert r.dns_query == "example.com"


def test_non_ip_packets_are_skipped(tmp_path):
    arp = eth() / ARP(hwsrc=MAC_A, psrc="10.0.0.1", pdst="10.0.0.2")
    tcp = eth() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP()
    recs = list(iter_records(make_pcap(tmp_path, [arp, tcp])))
    assert len(recs) == 1


def test_records_keep_capture_order(tmp_path):
    pkts = [eth() / IP(src="10.0.0.9", dst=f"10.0.0.{i}") / TCP() for i in range(1, 4)]
    recs = list(iter_records(make_pcap(tmp_path, pkts)))
    assert [r.dst for r in recs] == ["10.0.0.1", "10.0.0.2", "10.0.0.3"]


def test_garbage_to_port_53_does_not_crash(tmp_path):
    pkt = eth() / IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=1234, dport=53) / Raw(load=b"\xff" * 20)
    recs = list(iter_records(make_pcap(tmp_path, [pkt])))
    assert len(recs) == 1
    assert recs[0].dns_query is None


class _FakePkt:
    """Giả gói DNS mà qd không phải câu hỏi hợp lệ."""

    def __init__(self, qd):
        self.qd = qd

    def __getitem__(self, layer):
        return self


def test_dns_name_returns_none_when_qd_is_not_a_question():
    assert _dns_name(_FakePkt(Raw(load=b"x"))) is None
    assert _dns_name(_FakePkt(None)) is None
    assert _dns_name(_FakePkt([])) is None
