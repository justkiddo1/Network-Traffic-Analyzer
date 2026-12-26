import json

from netanal.models import Alert, PacketRecord
from netanal.report import alert_to_dict, render_json, render_ndjson
from netanal.stats import summarize


def make_alert(src="1.2.3.4", severity="high"):
    return Alert(
        rule_id="port_scan_burst",
        src=src,
        first_ts=1_700_000_000.0,
        last_ts=1_700_000_060.0,
        distinct_targets=150,
        probe_count=160,
        severity=severity,
        sample_targets=("10.0.0.1:80", "10.0.0.1:443", "10.0.0.2:22"),
        scan_type="syn",
    )


def test_alert_to_dict_fields():
    d = alert_to_dict(make_alert())
    assert d["src_ip"] == "1.2.3.4"
    assert d["first_seen"] == "2023-11-14T22:13:20+00:00"
    assert d["last_seen"] == "2023-11-14T22:14:20+00:00"
    assert d["duration_seconds"] == 60.0
    assert d["distinct_targets"] == 150
    assert d["mitre_technique"] == "T1595"
    assert "source_file" not in d
    # --- MỚI ---
    assert d["scan_type"] == "syn"
    assert d["sample_targets"] == ["10.0.0.1:80", "10.0.0.1:443", "10.0.0.2:22"]


def test_render_json_structure():
    recs = [PacketRecord(ts=1.0, src="9.9.9.9", dst="10.0.0.1", proto="TCP", length=100)]
    alerts = [make_alert(), make_alert("5.6.7.8", severity="medium")]
    data = json.loads(render_json(summarize(recs), alerts, "x.pcap"))
    assert data["source_file"] == "x.pcap"
    assert data["summary"]["packets"] == 1
    assert data["summary"]["top_talkers"] == [{"ip": "9.9.9.9", "bytes": 100}]
    assert data["alerts_total"] == 2
    assert data["alerts_by_rule"] == {"port_scan_burst": 2}
    assert len(data["alerts"]) == 2
    # --- MỚI ---
    assert data["alerts"][0]["scan_type"] == "syn"
    assert "sample_targets" in data["alerts"][0]


def test_ndjson_one_object_per_line():
    lines = render_ndjson([make_alert(), make_alert("5.6.7.8")], "x.pcap").splitlines()
    assert len(lines) == 2
    assert [json.loads(line)["src_ip"] for line in lines] == ["1.2.3.4", "5.6.7.8"]
    assert all(json.loads(line)["source_file"] == "x.pcap" for line in lines)


def test_ndjson_empty_is_empty_string():
    assert render_ndjson([], "x.pcap") == ""


def test_non_ascii_path_round_trips():
    data = json.loads(render_json(summarize([]), [], "báo-cáo.pcap"))
    assert data["source_file"] == "báo-cáo.pcap"
