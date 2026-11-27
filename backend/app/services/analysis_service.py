from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import math
import re
from typing import Any

import numpy as np
import pandas as pd

from .model_service import CICIDSModel

LABEL_MAP = {
    "BENIGN": "BENIGN",
    "DDOS": "DDoS",
    "DOS HULK": "DoS",
    "DOS GOLDENEYE": "DoS",
    "DOS SLOWLORIS": "DoS",
    "DOS SLOWHTTPTEST": "DoS",
    "PORTSCAN": "Port Scan",
    "FTP-PATATOR": "Brute Force",
    "SSH-PATATOR": "Brute Force",
    "BOT": "Bot",
    "WEB ATTACK BRUTE FORCE": "Web Attack",
    "WEB ATTACK XSS": "Web Attack",
    "WEB ATTACK SQL INJECTION": "Web Attack",
    "INFILTRATION": "Infiltration",
    "HEARTBLEED": "Heartbleed",
}

ATTACK_WEIGHT = {
    "BENIGN": 0,
    "Port Scan": 18,
    "Brute Force": 22,
    "Web Attack": 22,
    "Bot": 24,
    "DDoS": 27,
    "DoS": 25,
    "Infiltration": 32,
    "Heartbleed": 32,
}


def clean_label(value: Any) -> str:
    if pd.isna(value):
        return "UNKNOWN"
    text = str(value).strip().replace("\ufffd", " ")
    text = re.sub(r"\s+", " ", text)
    key = text.upper()
    # Handle the three web-attack strings even when the source encoding differs.
    if key.startswith("WEB ATTACK") and "BRUTE" in key:
        return "Web Attack"
    if key.startswith("WEB ATTACK") and ("XSS" in key or "SQL" in key or "INJECTION" in key):
        return "Web Attack"
    return LABEL_MAP.get(key, text if text else "UNKNOWN")


def _first_column(frame: pd.DataFrame, candidates: list[str]) -> str | None:
    lookup = {str(col).strip().lower(): col for col in frame.columns}
    for candidate in candidates:
        if candidate.lower() in lookup:
            return lookup[candidate.lower()]
    return None


def _protocol_name(value: Any) -> str:
    try:
        number = int(float(value))
        return {6: "TCP", 17: "UDP", 1: "ICMP", 58: "ICMPv6"}.get(number, str(number))
    except (TypeError, ValueError):
        return str(value) if pd.notna(value) else "Unknown"


def _risk_for_group(group: pd.DataFrame, label_col: str, dst_port_col: str | None,
                    packet_rate_col: str | None) -> tuple[int, str, list[str]]:
    labels = group[label_col].astype(str)
    counts = Counter(x for x in labels if x.lower() not in {"benign", "unknown", "unclassified"})
    attack_type = counts.most_common(1)[0][0] if counts else "Anomalous traffic"
    base = ATTACK_WEIGHT.get(attack_type, 15)
    suspicious_count = int((~labels.str.lower().isin(["benign", "unknown", "unclassified"])).sum())
    volume_points = min(25, int(math.log10(suspicious_count + 1) * 10))
    evidence: list[str] = [f"{suspicious_count:,} flow record(s) classified as suspicious in this source-IP group."]
    score = base + volume_points

    if dst_port_col:
        ports = pd.to_numeric(group[dst_port_col], errors="coerce").dropna().nunique()
        if ports >= 10:
            score += min(20, int(ports / 2))
            evidence.append(f"Contacted {ports} distinct destination ports in the uploaded records.")
    if packet_rate_col:
        rates = pd.to_numeric(group[packet_rate_col], errors="coerce").replace([np.inf, -np.inf], np.nan).dropna()
        if len(rates) and rates.max() > 0:
            threshold = rates.quantile(0.99)
            if rates.max() >= threshold and threshold > 0:
                score += 8
                evidence.append("At least one flow has a packet rate at or above this source group's 99th-percentile threshold.")
    score = min(100, score)
    severity = "CRITICAL" if score >= 85 else "HIGH" if score >= 65 else "MEDIUM" if score >= 40 else "LOW"
    return score, severity, [f"Most frequent classification: {attack_type}.", *evidence]


def analyze_frame(frame: pd.DataFrame, model: CICIDSModel, filename: str) -> dict[str, Any]:
    frame = frame.copy()
    frame.columns = [str(c).strip() for c in frame.columns]
    # Make duplicate headers unambiguous instead of silently using the wrong field.
    seen: dict[str, int] = {}
    unique_columns = []
    for col in frame.columns:
        seen[col] = seen.get(col, 0) + 1
        unique_columns.append(col if seen[col] == 1 else f"{col}_{seen[col]}")
    frame.columns = unique_columns

    source_col = _first_column(frame, ["Source IP", "Src IP", "src_ip", "source_ip"])
    destination_col = _first_column(frame, ["Destination IP", "Dst IP", "dst_ip", "destination_ip"])
    src_port_col = _first_column(frame, ["Source Port", "Src Port", "src_port"])
    dst_port_col = _first_column(frame, ["Destination Port", "Dst Port", "dst_port"])
    protocol_col = _first_column(frame, ["Protocol", "protocol"])
    timestamp_col = _first_column(frame, ["Timestamp", "timestamp", "Flow Start Time"])
    label_col_raw = _first_column(frame, ["Label", "Attack Type", "attack_type"])
    packet_rate_col = _first_column(frame, ["Flow Packets/s", "Flow Packets per Second"])

    if label_col_raw:
        frame["_ground_truth"] = frame[label_col_raw].map(clean_label)

    ml_predictions: list[str] | None = None
    ml_confidences: list[float] | None = None
    ml_error: str | None = None
    if model.ready:
        try:
            ml_predictions, ml_confidences = model.predict(frame)
        except Exception as exc:
            ml_error = str(exc)

    if ml_predictions is not None:
        frame["_analysis_label"] = ml_predictions
        mode = "ml_model"
        label_description = "Predictions from the exported notebook model"
        confidence_values = ml_confidences or [0.0] * len(frame)
        frame["_confidence"] = confidence_values
    elif label_col_raw:
        frame["_analysis_label"] = frame["_ground_truth"]
        frame["_confidence"] = np.nan
        mode = "benchmark_labels"
        label_description = "Ground-truth labels from the uploaded CICIDS2017 dataset; not ML predictions"
    else:
        # Without a model or dataset labels, we refuse to invent attack classes.
        frame["_analysis_label"] = "Unclassified"
        frame["_confidence"] = np.nan
        mode = "rule_only"
        label_description = "No trained model or ground-truth label column; only metadata/rule indicators are available"

    labels = frame["_analysis_label"].astype(str)
    benign_mask = labels.str.lower().eq("benign")
    suspicious_mask = ~benign_mask & ~labels.str.lower().isin(["unknown", "unclassified"])
    total = len(frame)
    attack_counts = labels[~benign_mask].value_counts().to_dict()
    attack_counts.pop("Unclassified", None)
    attack_counts.pop("UNKNOWN", None)

    alerts: list[dict[str, Any]] = []
    top_ips: list[dict[str, Any]] = []
    if source_col:
        suspicious = frame.loc[suspicious_mask & frame[source_col].notna()]
        for ip, group in suspicious.groupby(source_col, sort=False):
            score, severity, evidence = _risk_for_group(group, "_analysis_label", dst_port_col, packet_rate_col)
            attack_type = group["_analysis_label"].value_counts().index[0]
            confidence = group["_confidence"].dropna()
            item = {
                "source_ip": str(ip),
                "destination_ips": int(group[destination_col].nunique()) if destination_col else None,
                "flows": int(len(group)),
                "attack_type": str(attack_type),
                "risk_score": score,
                "severity": severity,
                "ml_confidence": round(float(confidence.mean()), 4) if len(confidence) else None,
                "evidence": evidence,
                "destination_ports": int(pd.to_numeric(group[dst_port_col], errors="coerce").nunique()) if dst_port_col else None,
            }
            top_ips.append(item)
            alerts.append({**item, "alert_id": f"IP-{len(alerts)+1:04d}", "status": "NEW"})
        top_ips.sort(key=lambda x: (x["risk_score"], x["flows"]), reverse=True)
        alerts.sort(key=lambda x: (x["risk_score"], x["flows"]), reverse=True)

    protocol_distribution: dict[str, int] = {}
    if protocol_col:
        protocol_distribution = frame[protocol_col].map(_protocol_name).value_counts().to_dict()

    timeline: dict[str, int] = {}
    if timestamp_col:
        parsed = pd.to_datetime(frame[timestamp_col], errors="coerce", dayfirst=False, utc=True)
        valid = parsed.dropna()
        if len(valid):
            timeline = valid.dt.floor("h").astype(str).value_counts().sort_index().tail(48).to_dict()

    suspicious_rows = frame.loc[suspicious_mask].copy()
    sample_cols = [c for c in [source_col, destination_col, src_port_col, dst_port_col, protocol_col, timestamp_col] if c]
    sample_cols += ["_analysis_label", "_confidence"]
    sample_cols = list(dict.fromkeys(sample_cols))
    suspicious_samples = suspicious_rows[sample_cols].head(100).replace({np.nan: None}).to_dict(orient="records")

    model_info = model.info
    if model.ready and ml_predictions is None:
        model_info = {**model_info, "applied": False, "message": ml_error or "Model was not applied."}
    elif model.ready:
        model_info = {**model_info, "applied": True}
    else:
        model_info = {**model_info, "applied": False}

    now_utc = datetime.now(timezone.utc)
    return {
        "report_id": now_utc.strftime("NIDS-%Y%m%d-%H%M%S"),
        "created_at": now_utc.isoformat(),
        "filename": filename,
        "analysis_mode": mode,
        "label_description": label_description,
        "model": model_info,
        "summary": {
            "total_flows": int(total),
            "benign_flows": int(benign_mask.sum()),
            "suspicious_flows": int(suspicious_mask.sum()),
            "unclassified_flows": int(labels.str.lower().isin(["unknown", "unclassified"]).sum()),
            "unique_source_ips": int(frame[source_col].nunique()) if source_col else 0,
            "flagged_source_ips": int(len(top_ips)),
            "critical_alerts": sum(1 for a in alerts if a["severity"] == "CRITICAL"),
            "high_alerts": sum(1 for a in alerts if a["severity"] == "HIGH"),
        },
        "attack_distribution": [
            {"attack_type": str(k), "flows": int(v)}
            for k, v in sorted(attack_counts.items(), key=lambda x: x[1], reverse=True)
        ],
        "top_source_ips": top_ips[:50],
        "alerts": alerts[:100],
        "protocol_distribution": [{"protocol": str(k), "flows": int(v)} for k, v in protocol_distribution.items()],
        "timeline": [{"time": str(k), "flows": int(v)} for k, v in timeline.items()],
        "suspicious_flow_samples": suspicious_samples,
        "columns_detected": {
            "source_ip": source_col,
            "destination_ip": destination_col,
            "source_port": src_port_col,
            "destination_port": dst_port_col,
            "protocol": protocol_col,
            "timestamp": timestamp_col,
            "dataset_label": label_col_raw,
        },
        "limitations": [
            "A source IP is an observed address in the log, not proof of an attacker's real-world identity.",
            "Risk scores are heuristic prioritization scores, not calibrated probabilities of compromise.",
            "When the report mode is benchmark_labels, attack names come from the CSV Label column and are not model predictions.",
            "The supplied notebook's preprocessing and SMOTE were performed before the train/test split; its reported validation results may be optimistic.",
        ],
    }
