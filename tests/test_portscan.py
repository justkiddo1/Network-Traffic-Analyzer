from netanal.models import Alert, PacketRecord
from netanal.portscan import PortScanConfig, detect_port_scans, group_by_subnet24

SERVER = "10.0.0.99"


def pkt(ts, src, dport, flags="S", dst=SERVER):
    return PacketRecord(ts=ts, src=src, dst=dst, proto="TCP", length=54,
                        sport=40000, dport=dport, tcp_flags=flags)


def test_fast_scan_detected():
    recs = [pkt(i * 0.1, "1.1.1.1", 1000 + i) for i in range(150)]  # 150 cổng trong ~15 giây
    alerts = detect_port_scans(recs)
    assert len(alerts) == 1
    a = alerts[0]
    assert (a.rule_id, a.src, a.severity) == ("port_scan_burst", "1.1.1.1", "high")
    assert (a.distinct_targets, a.syn_count) == (150, 150)


def test_slow_scan_detected_as_slow():
    recs = [pkt(i * 3600, "2.2.2.2", 1000 + i) for i in range(120)]  # mỗi giờ một cổng
    alerts = detect_port_scans(recs)
    assert [(a.rule_id, a.severity) for a in alerts] == [("port_scan_cumulative", "medium")]


def test_two_bursts_far_apart_are_slow_not_fast():
    first = [pkt(i * 0.1, "3.3.3.3", 1000 + i) for i in range(60)]
    second = [pkt(1000 + i * 0.1, "3.3.3.3", 2000 + i) for i in range(60)]
    alerts = detect_port_scans(first + second)
    assert [a.rule_id for a in alerts] == ["port_scan_cumulative"]


def test_few_ports_not_flagged():
    recs = [pkt(i, "4.4.4.4", 1000 + i) for i in range(5)]
    assert detect_port_scans(recs) == []


def test_repeated_same_port_is_not_a_scan():
    recs = [pkt(i * 0.01, "5.5.5.5", 80) for i in range(500)]
    assert detect_port_scans(recs) == []


def test_only_syn_without_ack_counts():
    recs = [pkt(i * 0.1, "6.6.6.6", 1000 + i, flags="SA") for i in range(150)]
    recs += [pkt(i * 0.1, "6.6.6.6", 3000 + i, flags="RA") for i in range(150)]
    assert detect_port_scans(recs) == []


def test_thresholds_are_configurable():
    cfg = PortScanConfig(fast_targets=10, fast_window=5.0, slow_targets=1000)
    recs = [pkt(i * 0.1, "7.7.7.7", 1000 + i) for i in range(10)]
    assert [a.rule_id for a in detect_port_scans(recs, cfg)] == ["port_scan_burst"]

def test_group_by_subnet24_counts_sources_per_network():
    def alert(src):
        return Alert(rule_id="port_scan_cumulative", src=src, first_ts=0, last_ts=1,
                     distinct_targets=100, syn_count=100, severity="medium")

    alerts = [alert("85.217.140.4"), alert("85.217.140.5"), alert("1.2.3.4")]
    assert group_by_subnet24(alerts) == [("85.217.140.0/24", 2), ("1.2.3.0/24", 1)]
