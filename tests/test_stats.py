from netanal.models import PacketRecord
from netanal.stats import summarize


def rec(ts, src, proto="TCP", length=100):
    return PacketRecord(ts=ts, src=src, dst="10.0.0.99", proto=proto, length=length)


def test_totals_and_protocols():
    s = summarize([rec(0, "a"), rec(0.5, "a", proto="DNS"), rec(1.2, "b", length=300)])
    assert s.packets == 3
    assert s.bytes == 500
    assert s.by_proto == {"TCP": 2, "DNS": 1}


def test_top_talkers_sorted_by_bytes():
    s = summarize([rec(0, "a", length=100), rec(0, "b", length=500), rec(0, "a", length=100)])
    assert s.top_talkers(1) == [("b", 500)]
    assert s.top_talkers(2) == [("b", 500), ("a", 200)]


def test_timeline_buckets_by_second():
    s = summarize([rec(0.1, "a"), rec(0.9, "a"), rec(1.1, "a")])
    assert s.timeline() == [(0, 200), (1, 100)]


def test_empty_input():
    s = summarize([])
    assert s.packets == 0
    assert s.duration == 0.0
    assert s.timeline() == []
