import json

import pytest
from scapy.all import IP, TCP

from netanal.__main__ import main
from tests.helpers import eth, make_pcap


def scan_pcap(tmp_path):
    """120 SYN từ một nguồn tới 120 cổng khác nhau: đủ để bị báo là quét."""
    pkts = [
        eth() / IP(src="6.6.6.6", dst="10.0.0.1") / TCP(sport=4000, dport=1000 + i, flags="S")
        for i in range(120)
    ]
    return make_pcap(tmp_path, pkts)


def test_cli_json_to_file(tmp_path):
    out = tmp_path / "r.json"
    assert main([str(scan_pcap(tmp_path)), "-f", "json", "-o", str(out)]) == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["summary"]["packets"] == 120
    assert data["alerts_total"] == 1
    assert data["alerts"][0]["src_ip"] == "6.6.6.6"
    assert data["alerts"][0]["rule_id"].startswith("port_scan")
    # --- MỚI ---
    assert data["alerts"][0]["scan_type"] == "syn"
    assert len(data["alerts"][0]["sample_targets"]) > 0


def test_cli_ndjson_to_stdout(tmp_path, capsys):
    assert main([str(scan_pcap(tmp_path)), "-f", "ndjson"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 1
    assert json.loads(lines[0])["src_ip"] == "6.6.6.6"


def test_cli_output_needs_machine_format(tmp_path):
    with pytest.raises(SystemExit) as e:
        main([str(scan_pcap(tmp_path)), "-o", str(tmp_path / "x.txt")])
    assert e.value.code == 2


def test_cli_missing_file_returns_2(tmp_path):
    assert main([str(tmp_path / "nope.pcap")]) == 2


# --- MỚI ---
def test_cli_custom_threshold(tmp_path):
    """Với --fast-targets 50, 60 SYN vẫn phải alert."""
    pkts = [
        eth() / IP(src="7.7.7.7", dst="10.0.0.1") / TCP(sport=4000, dport=2000 + i, flags="S")
        for i in range(60)
    ]
    pcap = make_pcap(tmp_path, pkts)
    out = tmp_path / "r2.json"
    assert main([str(pcap), "-f", "json", "-o", str(out), "--fast-targets", "50"]) == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["alerts_total"] == 1
    assert data["alerts"][0]["rule_id"] == "port_scan_burst"