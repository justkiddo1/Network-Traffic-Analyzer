from netanal.models import Alert, PacketRecord
from netanal.portscan import PortScanConfig, detect_port_scans, group_by_subnet24

SERVER = "10.0.0.99"


def pkt(ts, src, dport, flags="S", dst=SERVER, proto="TCP"):
    return PacketRecord(
        ts=ts, src=src, dst=dst, proto=proto, length=54,
        sport=40000, dport=dport, tcp_flags=flags,
    )

def test_fast_scan_detected():
    recs = [pkt(i * 0.1, "1.1.1.1", 1000 + i) for i in range(150)]  # 150 cổng trong ~15 giây
    alerts = detect_port_scans(recs)
    assert len(alerts) == 1
    a = alerts[0]
    assert (a.rule_id, a.src, a.severity) == ("port_scan_burst", "1.1.1.1", "high")
    assert (a.distinct_targets, a.probe_count) == (150, 150)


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
                     distinct_targets=100, probe_count=100, severity="medium")

    alerts = [alert("85.217.140.4"), alert("85.217.140.5"), alert("1.2.3.4")]
    assert group_by_subnet24(alerts) == [("85.217.140.0/24", 2), ("1.2.3.0/24", 1)]

def test_fin_scan_detected():
    recs = [pkt(i * 0.1, "8.8.8.8", 2000 + i, flags="F") for i in range(120)]
    alerts = detect_port_scans(recs)
    assert len(alerts) == 1
    assert alerts[0].scan_type == "fin"
    assert alerts[0].rule_id == "port_scan_burst"


def test_null_scan_detected():
    recs = [pkt(i * 0.1, "9.9.9.9", 3000 + i, flags="") for i in range(120)]
    alerts = detect_port_scans(recs)
    assert len(alerts) == 1
    assert alerts[0].scan_type == "null"


def test_xmas_scan_detected():
    # FIN + PSH + URG
    recs = [pkt(i * 0.1, "10.10.10.10", 4000 + i, flags="FPU") for i in range(120)]
    alerts = detect_port_scans(recs)
    assert len(alerts) == 1
    assert alerts[0].scan_type == "xmas"


def test_udp_scan_detected():
    recs = [
        pkt(i * 0.1, "11.11.11.11", 5000 + i, flags="", proto="UDP")
        for i in range(120)
    ]
    alerts = detect_port_scans(recs)
    assert len(alerts) == 1
    assert alerts[0].scan_type == "udp"
    assert alerts[0].rule_id == "port_scan_burst"


def test_mixed_scan_types():
    # 60 SYN + 60 FIN → mixed
    syn = [pkt(i * 0.1, "12.12.12.12", 1000 + i, flags="S") for i in range(60)]
    fin = [pkt(10 + i * 0.1, "12.12.12.12", 2000 + i, flags="F") for i in range(60)]
    alerts = detect_port_scans(syn + fin)
    assert len(alerts) == 1
    assert alerts[0].scan_type == "mixed"
    assert alerts[0].distinct_targets == 120


def test_sample_targets_limited():
    cfg = PortScanConfig(fast_targets=50, sample_size=5)
    recs = [pkt(i * 0.05, "13.13.13.13", 6000 + i) for i in range(80)]
    alerts = detect_port_scans(recs, cfg)
    assert len(alerts) == 1
    assert len(alerts[0].sample_targets) == 5

def test_udp_replies_not_flagged():
    recs = []
    for i in range(150):
        c = f"20.0.0.{i}"
        recs.append(PacketRecord(ts=i, src=c, dst=SERVER, proto="UDP",
                                 length=54, sport=50000, dport=443))
        recs.append(PacketRecord(ts=i + 0.1, src=SERVER, dst=c, proto="UDP",
                                 length=54, sport=443, dport=50000))
    assert detect_port_scans(recs) == []

