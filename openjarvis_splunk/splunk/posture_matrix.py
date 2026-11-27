"""
Real-Time Multi-Tier Health Matrix & Unified Observability Posture Evaluator.
Scans all 5 Security Log Tiers (realagin.tistory.com/38) + 3 Core Infrastructure Tiers simultaneously
to provide a single-pane-of-glass SecOps & SRE Health Matrix.
"""

from __future__ import annotations

from typing import Any, Dict, List
import numpy as np


def evaluate_global_posture_matrix(splunk_connector: Any, inject_spike: bool = False) -> Dict[str, Any]:
    tiers = [
        {"metric": "pfsense_firewall_blocks", "label": "pfSense Firewall", "index": "fw_pfsense", "unit": "blocks/h", "warn_thresh": 125.0},
        {"metric": "ips_suricata_drops", "label": "Suricata IPS", "index": "ips_suricata", "unit": "drops/h", "warn_thresh": 35.0},
        {"metric": "ids_sguild_alerts", "label": "Sguild IDS (syslog-ng)", "index": "ids_sguild", "unit": "alerts/h", "warn_thresh": 28.0},
        {"metric": "linux_auth_failures", "label": "Linux auth.log (UF)", "index": "linux_audit", "unit": "fails/h", "warn_thresh": 45.0},
        {"metric": "nginx_waf_attacks", "label": "Nginx & ModSecurity", "index": "web_nginx", "unit": "waf/h", "warn_thresh": 55.0},
        {"metric": "cpu_usage", "label": "Core Server CPU", "index": "main", "unit": "%", "warn_thresh": 78.0},
        {"metric": "mem_usage", "label": "Core Server Memory", "index": "main", "unit": "%", "warn_thresh": 84.0},
        {"metric": "error_rate", "label": "Web Production 5xx", "index": "web_prod", "unit": "err/h", "warn_thresh": 30.0},
    ]

    matrix: List[Dict[str, Any]] = []
    healthy_count = 0

    for t in tiers:
        recs, _ = splunk_connector.execute_spl(
            f'index="{t["index"]}"',
            metric=t["metric"],
            horizon_hours=24,
            inject_spike=inject_spike,
        )
        vals = [float(r["value"]) for r in recs if not np.isnan(float(r["value"]))]
        latest_val = round(vals[-1], 1) if vals else 0.0
        mean_24h = round(float(np.mean(vals[-24:])), 1) if vals else 0.0
        status = "CRITICAL" if latest_val >= t["warn_thresh"] * 1.25 else ("WARNING" if latest_val >= t["warn_thresh"] else "HEALTHY")
        if status == "HEALTHY":
            healthy_count += 1

        matrix.append(
            {
                "metric": t["metric"],
                "label": t["label"],
                "index": t["index"],
                "latest_value": latest_val,
                "mean_24h": mean_24h,
                "unit": t["unit"],
                "status": status,
            }
        )

    health_score = round((healthy_count / len(tiers)) * 100.0, 1)
    return {
        "overall_health_pct": health_score,
        "tiers": matrix,
    }
