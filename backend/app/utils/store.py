"""In-memory alert store with deduplication and correlation."""
import uuid
import time
from typing import List, Optional
from collections import defaultdict

_alerts: List[dict] = []
_ip_history: dict = defaultdict(list)  # src_ip -> list of alert timestamps


def store_alert(alert_data: dict) -> str:
    alert_id = str(uuid.uuid4())[:8].upper()
    alert_data["id"]         = alert_id
    alert_data["timestamp"]  = time.time()
    alert_data["timestamp_str"] = time.strftime("%Y-%m-%d %H:%M:%S")
    alert_data["feedback"]   = None

    src_ip = alert_data.get("src_ip", "")
    if src_ip:
        _ip_history[src_ip].append(alert_data["timestamp"])
        # Keep last 50 timestamps per IP
        _ip_history[src_ip] = _ip_history[src_ip][-50:]

    _alerts.append(alert_data)
    if len(_alerts) > 500:
        _alerts.pop(0)
    return alert_id


def get_alerts(limit: int = 100, severity: Optional[str] = None) -> List[dict]:
    result = list(reversed(_alerts))
    if severity:
        result = [a for a in result if a.get("severity") == severity]
    return result[:limit]


def get_alert(alert_id: str) -> Optional[dict]:
    for a in _alerts:
        if a["id"] == alert_id:
            return a
    return None


def set_feedback(alert_id: str, feedback: str) -> bool:
    for a in _alerts:
        if a["id"] == alert_id:
            a["feedback"] = feedback
            return True
    return False


def get_ip_frequency(ip: str) -> int:
    cutoff = time.time() - 3600  # last 1 hour
    return sum(1 for t in _ip_history.get(ip, []) if t > cutoff)


def get_stats() -> dict:
    severities = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    threats = {}
    for a in _alerts:
        sev = a.get("severity", "Low")
        severities[sev] = severities.get(sev, 0) + 1
        tt = a.get("threat_type", "Unknown")
        threats[tt] = threats.get(tt, 0) + 1

    return {
        "total":      len(_alerts),
        "severities": severities,
        "threats":    dict(sorted(threats.items(), key=lambda x: -x[1])[:8]),
        "top_ips":    _get_top_ips(5),
    }


def _get_top_ips(n: int) -> list:
    ip_counts = defaultdict(int)
    for a in _alerts:
        ip = a.get("src_ip", "")
        if ip:
            ip_counts[ip] += 1
    return [{"ip": ip, "count": c} for ip, c in sorted(ip_counts.items(), key=lambda x: -x[1])[:n]]
