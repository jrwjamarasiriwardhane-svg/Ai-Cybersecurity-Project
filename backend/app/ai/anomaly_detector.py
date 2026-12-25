import math
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Any

from app.ai.ml_model import ml_anomaly_model


SUSPICIOUS_INDICATORS = re.compile(
    r"(failed|invalid|unauthorized|denied|shadow|encoded|-enc|certutil|"
    r"rundll32|mimikatz|nc\s+-e|/dev/tcp|curl\s+.*\|)",
    re.IGNORECASE,
)


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _parse_ts(value: str | datetime) -> datetime:
    if isinstance(value, datetime):
        ts = value
    else:
        ts = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return ts.astimezone(timezone.utc)


def _z_score(value: float, values: list[float]) -> float:
    if len(values) < 2:
        return 0.0
    mean = sum(values) / len(values)
    variance = sum((v - mean) ** 2 for v in values) / len(values)
    std = math.sqrt(variance)
    if std < 1e-6:
        return 0.0
    return (value - mean) / std


def analyze_behavioral_anomalies(events: list[dict[str, Any]]) -> dict[str, Any]:
    """
    Hybrid Behavioral ML Anomaly Detector combining:
    1) Unsupervised scikit-learn Isolation Forest (trained on baseline behavior)
    2) Population Z-Score + Shannon Entropy statistical scoring
    """
    if not events:
        return {
            "total_events_profiled": 0,
            "model_architecture": "Ensemble(IsolationForest + ZScore/Entropy)",
            "baseline_stats": {
                "unique_ips": 0,
                "unique_hosts": 0,
                "unique_users": 0,
                "global_failure_rate": 0.0,
            },
            "anomalies": [],
        }

    ip_buckets: dict[str, list[dict[str, Any]]] = defaultdict(list)
    host_buckets: dict[str, list[dict[str, Any]]] = defaultdict(list)
    unique_users = set()
    total_failures = 0

    for ev in events:
        etype = ev.get("event_type", "")
        if "failed" in etype or "invalid_user" in etype:
            total_failures += 1
        if ev.get("username"):
            unique_users.add(ev["username"])
        if ev.get("src_ip"):
            ip_buckets[ev["src_ip"]].append(ev)
        if ev.get("host"):
            host_buckets[ev["host"]].append(ev)

    entity_profiles: list[dict[str, Any]] = []

    def build_features(entity_type: str, entity_id: str, group: list[dict[str, Any]]) -> dict[str, Any]:
        timestamps = sorted(_parse_ts(e["timestamp"]) for e in group)
        span_minutes = max(
            (timestamps[-1] - timestamps[0]).total_seconds() / 60.0,
            1.0,
        )
        burst_velocity = len(group) / span_minutes

        failures = sum(
            1 for e in group
            if "failed" in e.get("event_type", "") or "invalid_user" in e.get("event_type", "")
        )
        successes = sum(1 for e in group if "success" in e.get("event_type", ""))
        priv_events = sum(
            1 for e in group
            if any(k in e.get("event_type", "") for k in ("sudo", "privilege", "process_created"))
        )
        off_hours = sum(1 for ts in timestamps if ts.hour < 6 or ts.hour >= 22)
        suspicious_hits = sum(
            1 for e in group
            if SUSPICIOUS_INDICATORS.search(f"{e.get('message', '')} {e.get('raw', '')}")
        )
        avg_entropy = sum(_shannon_entropy(e.get("message", "")) for e in group) / len(group)
        distinct_targets = len({e.get("username") for e in group if e.get("username")})
        distinct_hosts = len({e.get("host") for e in group if e.get("host")})

        return {
            "entity_type": entity_type,
            "entity": entity_id,
            "event_count": len(group),
            "burst_velocity": round(burst_velocity, 2),
            "failure_ratio": round(failures / len(group), 3),
            "priv_ratio": round(priv_events / len(group), 3),
            "off_hours_ratio": round(off_hours / len(group), 3),
            "suspicious_ratio": round(suspicious_hits / len(group), 3),
            "avg_entropy": round(avg_entropy, 2),
            "distinct_targets": distinct_targets,
            "distinct_hosts": distinct_hosts,
            "success_after_failure": bool(failures >= 3 and successes >= 1),
            "sample_event_ids": [e["id"] for e in group[:10] if "id" in e],
        }

    for ip, group in ip_buckets.items():
        entity_profiles.append(build_features("source_ip", ip, group))
    for host, group in host_buckets.items():
        entity_profiles.append(build_features("host", host, group))

    velocities = [p["burst_velocity"] for p in entity_profiles]
    entropies = [p["avg_entropy"] for p in entity_profiles]
    failure_ratios = [p["failure_ratio"] for p in entity_profiles]
    target_counts = [float(p["distinct_targets"]) for p in entity_profiles]

    scored_anomalies = []
    for p in entity_profiles:
        z_vel = max(0.0, _z_score(p["burst_velocity"], velocities))
        z_ent = max(0.0, _z_score(p["avg_entropy"], entropies))
        z_fail = max(0.0, _z_score(p["failure_ratio"], failure_ratios))
        z_tgt = max(0.0, _z_score(float(p["distinct_targets"]), target_counts))

        statistical_raw = (
            min(28.0, p["failure_ratio"] * 26.0 + z_fail * 6.0)
            + min(22.0, p["suspicious_ratio"] * 22.0)
            + min(18.0, z_vel * 7.5 + (6.0 if p["burst_velocity"] >= 2.0 else 0.0))
            + min(14.0, p["priv_ratio"] * 18.0)
            + min(10.0, z_ent * 5.0 + (4.0 if p["avg_entropy"] >= 4.4 else 0.0))
            + min(10.0, z_tgt * 5.0 + (5.0 if p["distinct_targets"] >= 4 else 0.0))
            + (12.0 if p["success_after_failure"] else 0.0)
        )
        statistical_score = min(99.0, max(5.0, statistical_raw))

        iforest_res = ml_anomaly_model.score_entity(p)
        ensemble_score = int(
            round(
                min(
                    99,
                    max(5, 0.55 * iforest_res["iforest_score"] + 0.45 * statistical_score),
                )
            )
        )

        factors = []
        if iforest_res["iforest_outlier"]:
            factors.append(
                f"Isolation Forest outlier flagged (ML score {iforest_res['iforest_score']}/100)"
            )
        if p["failure_ratio"] >= 0.5:
            factors.append(f"High auth failure rate ({int(p['failure_ratio'] * 100)}%)")
        if p["success_after_failure"]:
            factors.append("Successful login observed alongside repeated failures")
        if p["burst_velocity"] >= 1.5 or z_vel >= 1.2:
            factors.append(f"Elevated event burst velocity ({p['burst_velocity']} events/min)")
        if p["distinct_targets"] >= 3:
            factors.append(f"Multi-account targeting ({p['distinct_targets']} usernames)")
        if p["priv_ratio"] >= 0.25:
            factors.append(f"Privileged execution spike ({int(p['priv_ratio'] * 100)}% of activity)")
        if p["avg_entropy"] >= 4.35 or z_ent >= 1.2:
            factors.append(f"High message/command entropy ({p['avg_entropy']} bits)")
        if p["off_hours_ratio"] >= 0.5:
            factors.append(f"Off-hours telemetry ({int(p['off_hours_ratio'] * 100)}%)")
        if not factors:
            factors.append("Within normal behavioral baseline")

        if ensemble_score >= 80:
            risk_level = "CRITICAL"
        elif ensemble_score >= 60:
            risk_level = "HIGH"
        elif ensemble_score >= 35:
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"

        scored_anomalies.append({
            **p,
            "anomaly_score": ensemble_score,
            "iforest_score": iforest_res["iforest_score"],
            "statistical_score": round(statistical_score, 1),
            "iforest_outlier": iforest_res["iforest_outlier"],
            "risk_level": risk_level,
            "z_scores": {
                "velocity": round(z_vel, 2),
                "entropy": round(z_ent, 2),
                "failure_rate": round(z_fail, 2),
                "target_spread": round(z_tgt, 2),
            },
            "contributing_factors": factors,
        })

    scored_anomalies.sort(key=lambda x: x["anomaly_score"], reverse=True)

    return {
        "total_events_profiled": len(events),
        "model_architecture": "Ensemble(IsolationForest + ZScore/Entropy)",
        "baseline_stats": {
            "unique_ips": len(ip_buckets),
            "unique_hosts": len(host_buckets),
            "unique_users": len(unique_users),
            "global_failure_rate": round(total_failures / len(events), 3),
        },
        "anomalies": scored_anomalies,
    }
