import json
from collections import Counter
from datetime import datetime, timezone

from netanal.models import Alert
from netanal.stats import Summary


def _iso(ts: float) -> str:
    """Epoch seconds -> ISO 8601 UTC string."""
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="seconds")


def alert_to_dict(a: Alert, source_file: str | None = None) -> dict:
    d = {
        "rule_id": a.rule_id,
        "severity": a.severity,
        "src_ip": a.src,
        "first_seen": _iso(a.first_ts),
        "last_seen": _iso(a.last_ts),
        "duration_seconds": round(a.last_ts - a.first_ts, 3),
        "distinct_targets": a.distinct_targets,
        "syn_count": a.syn_count,
        "mitre_technique": a.mitre,
        # enrichment
        "distinct_dsts": a.distinct_dsts,
        "top_ports": [{"port": p, "count": c} for p, c in a.top_ports],
        "top_dsts": [{"ip": ip, "count": c} for ip, c in a.top_dsts],
        "open_count": a.open_count,
        "closed_count": a.closed_count,
        "unknown_count": a.unknown_count,
    }
    if source_file is not None:
        d["source_file"] = source_file
    return d


def render_json(summary: Summary, alerts: list[Alert], source_file: str) -> str:
    report = {
        "source_file": source_file,
        "summary": {
            "packets": summary.packets,
            "bytes": summary.bytes,
            "duration_seconds": round(summary.duration, 3),
            "protocols": dict(summary.by_proto.most_common()),
            "top_talkers": [{"ip": ip, "bytes": b} for ip, b in summary.top_talkers(5)],
        },
        "alerts_total": len(alerts),
        "alerts_by_rule": dict(Counter(a.rule_id for a in alerts)),
        "alerts": [alert_to_dict(a) for a in alerts],
    }
    return json.dumps(report, indent=2)


def render_ndjson(alerts: list[Alert], source_file: str) -> str:
    """One JSON object per alert line; each line is self-contained."""
    return "\n".join(json.dumps(alert_to_dict(a, source_file)) for a in alerts)
