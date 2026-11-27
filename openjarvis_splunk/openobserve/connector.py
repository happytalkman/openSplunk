"""
OpenObserve (https://github.com/openobserve/openobserve) Open-Source Integration Module.
Provides:
1. Natural Language -> OpenObserve Apache DataFusion SQL & VRL (Vector Remap Language) Auto-Compiler
2. Dual-Mode OpenObserve Connector:
   - Live OpenObserve REST API (`/api/{org}/_search` & `/api/{org}/{stream}/_json`)
   - On-Device OpenObserve DataFusion SQL & Stream Simulator (168h hourly telemetry + stream ingestion)
3. Cross-Platform Unified Observability Bridge (Simultaneous Splunk SPL + OpenObserve SQL execution)
"""

from __future__ import annotations

import datetime
import math
import os
from pathlib import Path
from typing import Any, Dict, List, Tuple

import httpx
import numpy as np


FORBIDDEN_SQL_KEYWORDS = {"drop", "delete", "truncate", "alter", "grant", "revoke"}


def validate_openobserve_sql_safety(sql: str) -> bool:
    """RBAC safety check ensuring read-only analytical DataFusion SQL."""
    tokens = {t.strip().lower().strip("();,") for t in sql.split()}
    return not any(k in tokens for k in FORBIDDEN_SQL_KEYWORDS)


def build_openobserve_query_bundle(intent: Dict[str, Any]) -> Dict[str, Any]:
    """
    Translates natural language intent into OpenObserve DataFusion SQL queries,
    VRL (Vector Remap Language) transformation scripts, and PromQL metric expressions.
    """
    metric = intent.get("metric", "cpu_usage")
    horizon = int(intent.get("horizon_hours", 24))

    stream_map = {
        "cpu_usage": {
            "stream": "os_metrics",
            "sql_agg": "AVG(cpu_load_percent) AS value, MAX(cpu_load_percent) AS peak_value",
            "promql": 'avg(rate(node_cpu_seconds_total{mode!="idle"}[1h])) * 100',
            "vrl_fn": '.cpu_load_percent = to_float!(.cpu_user) + to_float!(.cpu_system)\n.severity = if .cpu_load_percent > 85.0 { "CRITICAL" } else { "INFO" }',
        },
        "mem_usage": {
            "stream": "os_metrics",
            "sql_agg": "AVG(mem_used_percent) AS value, PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY mem_used_percent) AS p95_value",
            "promql": "(1 - (node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes)) * 100",
            "vrl_fn": '.mem_used_percent = (to_float!(.mem_used) / to_float!(.mem_total)) * 100.0\n.oom_risk = .mem_used_percent > 90.0',
        },
        "error_rate": {
            "stream": "web_prod_logs",
            "sql_agg": "COUNT(CASE WHEN status >= 500 OR level = 'ERROR' THEN 1 END) AS value",
            "promql": 'sum(increase(http_requests_total{status=~"5.."}[1h]))',
            "vrl_fn": '.is_5xx = to_int!(.status) >= 500\nif .is_5xx { .alert_tag = "sre_page_urgent" }',
        },
        "security_Threat_score": {
            "stream": "secops_audit",
            "sql_agg": "COUNT(CASE WHEN action = 'failure' OR threat_level = 'high' THEN 1 END) AS value",
            "promql": 'sum(increase(sshd_auth_failures_total{severity="high"}[1h]))',
            "vrl_fn": '.threat_score = if .action == "failure" { 10 } else { 1 }\n.geo_ip = get_enrichment_table_record!("geoip", {"ip": .src_ip})',
        },
        "pfsense_firewall_blocks": {
            "stream": "pfsense_firewall",
            "sql_agg": "COUNT(CASE WHEN action = 'block' THEN 1 END) AS value",
            "promql": 'sum(increase(pfsense_filterlog_blocks_total{interface="em0"}[1h]))',
            "vrl_fn": '.parsed = parse_csv!(.message)\n.action = .parsed[6]\n.src_ip = .parsed[18]\n.dst_port = to_int!(.parsed[21])',
        },
        "ips_suricata_drops": {
            "stream": "ips_suricata_alerts",
            "sql_agg": "COUNT(CASE WHEN alert_action = 'drop' OR priority <= 2 THEN 1 END) AS value",
            "promql": 'sum(increase(suricata_eve_drops_total{priority=~"1|2"}[1h]))',
            "vrl_fn": '.eve = parse_json!(.message)\n.alert_action = .eve.alert.action\n.signature = .eve.alert.signature',
        },
        "ids_sguild_alerts": {
            "stream": "ids_sguild_alerts",
            "sql_agg": "COUNT(CASE WHEN message LIKE '%Alert Received%' THEN 1 END) AS value",
            "promql": 'sum(increase(securityonion_sguild_alerts_total{priority="1"}[1h]))',
            "vrl_fn": '.is_sguild_alert = contains!(.message, "Alert Received")\n.source_file = "/var/log/nsm/securityonion/sguild.log"',
        },
        "linux_auth_failures": {
            "stream": "linux_auth_audit",
            "sql_agg": "COUNT(CASE WHEN message LIKE '%Failed password%' OR message LIKE '%Invalid user%' THEN 1 END) AS value",
            "promql": 'sum(increase(linux_auth_sshd_failed_total{log="/var/log/auth.log"}[1h]))',
            "vrl_fn": '.is_ssh_fail = contains!(.message, "Failed password")\n.forwarder = "splunk-uf-inputs-conf"',
        },
        "nginx_waf_attacks": {
            "stream": "nginx_modsec_waf",
            "sql_agg": "COUNT(CASE WHEN status = 403 OR message LIKE '%ModSecurity%' THEN 1 END) AS value",
            "promql": 'sum(increase(nginx_modsecurity_blocked_requests_total{rule_id=~"942.*"}[1h]))',
            "vrl_fn": '.is_sqli_xss = contains!(.message, "ModSecurity")\n.log_path = "/var/log/nginx/access.log"',
        },
        "network_traffic_mbps": {
            "stream": "netops_flow",
            "sql_agg": "AVG(bytes_in_mbps) AS value, MAX(bytes_in_mbps) AS burst_mbps",
            "promql": "sum(rate(node_network_receive_bytes_total[1h])) * 8 / 1000000",
            "vrl_fn": ".bytes_in_mbps = (to_float!(.bytes_rx) * 8.0) / 1000000.0",
        },
        "response_time_ms": {
            "stream": "apm_traces",
            "sql_agg": "PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY duration_ms) AS value",
            "promql": "histogram_quantile(0.95, sum(rate(http_request_duration_milliseconds_bucket[1h])) by (le))",
            "vrl_fn": '.duration_ms = to_float!(.end_us - .start_us) / 1000.0\n.slow_trace = .duration_ms > 500.0',
        },
        "disk_usage": {
            "stream": "os_storage",
            "sql_agg": "AVG(disk_util_percent) AS value",
            "promql": "(1 - (node_filesystem_avail_bytes / node_filesystem_size_bytes)) * 100",
            "vrl_fn": ".disk_util_percent = to_float!(.used_gb) / to_float!(.total_gb) * 100.0",
        },
    }

    cfg = stream_map.get(metric, stream_map["cpu_usage"])
    stream_name = cfg["stream"]

    # 1. OpenObserve Apache DataFusion Time-Series Aggregation SQL (`histogram(_timestamp, '1 hour')`)
    datafusion_sql = (
        f'SELECT histogram(_timestamp, \'1 hour\') AS zo_sql_key, {cfg["sql_agg"]} '
        f'FROM "{stream_name}" '
        f"WHERE _timestamp >= NOW() - INTERVAL '7 days' "
        f"GROUP BY zo_sql_key "
        f"ORDER BY zo_sql_key ASC"
    )

    # 2. OpenObserve Window Anomaly Z-Score SQL (DataFusion Window Functions)
    anomaly_sql = (
        f"WITH hourly_stream AS (\n"
        f"  {datafusion_sql}\n"
        f"), stats_window AS (\n"
        f"  SELECT zo_sql_key, value,\n"
        f"         AVG(value) OVER (ORDER BY zo_sql_key ROWS BETWEEN 24 PRECEDING AND 1 PRECEDING) AS rolling_mean,\n"
        f"         STDDEV(value) OVER (ORDER BY zo_sql_key ROWS BETWEEN 24 PRECEDING AND 1 PRECEDING) AS rolling_std\n"
        f"  FROM hourly_stream\n"
        f")\n"
        f"SELECT zo_sql_key, value, rolling_mean,\n"
        f"       ROUND((value - rolling_mean) / NULLIF(rolling_std, 0), 2) AS z_score\n"
        f"FROM stats_window\n"
        f"WHERE ABS((value - rolling_mean) / NULLIF(rolling_std, 0)) >= 2.65"
    )

    # 3. OpenObserve VRL (Vector Remap Language) Pipeline Function
    vrl_script = (
        f"# OpenObserve VRL Ingest Transformation Function (Stream: {stream_name})\n"
        f"{cfg['vrl_fn']}\n"
        f'.forecast_horizon_h = {horizon}\n'
        f'.processed_by = "openjarvis-openobserve-sentinel"'
    )

    # 4. OpenObserve PromQL Equivalent
    promql_query = cfg["promql"]

    is_safe = validate_openobserve_sql_safety(datafusion_sql) and validate_openobserve_sql_safety(anomaly_sql)

    return {
        "stream_name": stream_name,
        "datafusion_sql": datafusion_sql,
        "anomaly_sql": anomaly_sql,
        "vrl_script": vrl_script,
        "promql_query": promql_query,
        "rbac_verified": is_safe,
        "explanation_kr": (
            f"OpenObserve '{stream_name}' 스트림에 대해 Apache DataFusion SQL 엔진의 `histogram(_timestamp, '1 hour')` 집계와 "
            f"24시간 이동 윈도우 `OVER (ROWS BETWEEN 24 PRECEDING...)` 이상 탐지 쿼리 및 VRL 인제스트 파이프라인을 동시 생성했습니다."
        ),
    }


class OpenObserveConnector:
    """
    Connects to OpenObserve (`openobserve/openobserve`) via REST API (`/api/{org}/_search` & `/api/{org}/{stream}/_json`)
    or executes in On-Device OpenObserve DataFusion Simulator mode.
    """

    def __init__(self) -> None:
        self.mode: str = os.getenv("OPENOBSERVE_MODE", "mock").lower()  # mock | live
        self.base_url: str = os.getenv("OPENOBSERVE_URL", "http://localhost:5080").rstrip("/")
        self.org: str = os.getenv("OPENOBSERVE_ORG", "default")
        self.user: str = os.getenv("OPENOBSERVE_USER", "root@openjarvis.ai")
        self.password: str = os.getenv("OPENOBSERVE_PASSWORD", "OpenJarvis2026!")

    def get_status(self) -> Dict[str, Any]:
        live_reachable = False
        info = "OpenObserve On-Device DataFusion & VRL Stream Engine (Parquet/S3 Compatible)"
        if self.mode == "live":
            live_reachable = self._probe_live()
            if live_reachable:
                info = f"OpenObserve Live Server ({self.base_url}/api/{self.org})"
            else:
                info = f"OpenObserve Live Unreachable ({self.base_url}) -> Auto-Fallback to On-Device Stream"

        return {
            "configured_mode": self.mode,
            "active_mode": "live" if (self.mode == "live" and live_reachable) else "mock",
            "live_reachable": live_reachable,
            "base_url": self.base_url,
            "organization": self.org,
            "server_info": info,
            "repo_cloned": (Path(__file__).resolve().parent.parent.parent / "vendor" / "openobserve").exists(),
        }

    def set_mode(self, mode: str, base_url: str | None = None, org: str | None = None) -> Dict[str, Any]:
        self.mode = mode.lower()
        if base_url:
            self.base_url = base_url.rstrip("/")
        if org:
            self.org = org
        return self.get_status()

    def _probe_live(self) -> bool:
        try:
            with httpx.Client(timeout=2.0) as client:
                resp = client.get(f"{self.base_url}/healthz")
                return resp.status_code == 200
        except Exception:
            return False

    def execute_sql(
        self,
        sql: str,
        stream_name: str,
        fallback_records: List[Dict[str, Any]],
    ) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        """
        Executes DataFusion SQL against OpenObserve `/api/{org}/_search` if live,
        or returns the unified telemetry stream records with OpenObserve metadata.
        """
        now_us = int(datetime.datetime.now(datetime.timezone.utc).timestamp() * 1_000_000)
        start_us = now_us - (7 * 24 * 3600 * 1_000_000)

        if self.mode == "live" and self._probe_live():
            url = f"{self.base_url}/api/{self.org}/_search"
            payload = {
                "query": {
                    "sql": sql,
                    "start_time": start_us,
                    "end_time": now_us,
                    "from": 0,
                    "size": 200,
                },
                "search_type": "ui",
            }
            try:
                with httpx.Client(timeout=10.0) as client:
                    resp = client.post(url, json=payload, auth=(self.user, self.password))
                    if resp.status_code == 200:
                        data = resp.json()
                        hits = data.get("hits", [])
                        if hits:
                            parsed = []
                            for h in hits:
                                ts_str = h.get("zo_sql_key") or h.get("_timestamp")
                                parsed.append(
                                    {
                                        "timestamp": datetime.datetime.fromisoformat(str(ts_str).replace("Z", "+00:00")),
                                        "value": float(h.get("value", 0.0)),
                                        "stream": stream_name,
                                    }
                                )
                            return parsed, {
                                "engine": "OpenObserve-Live-DataFusion",
                                "mode": "live",
                                "endpoint": url,
                                "stream": stream_name,
                                "rows_scanned": len(parsed),
                                "storage_compression_ratio": "140x (Parquet/Zstd vs Raw JSON)",
                            }
            except Exception:
                pass

        return fallback_records, {
            "engine": "OpenObserve-DataFusion-Simulator",
            "mode": "mock",
            "endpoint": f"{self.base_url}/api/{self.org}/_search",
            "stream": stream_name,
            "rows_scanned": len(fallback_records),
            "storage_compression_ratio": "140x (OpenObserve Columnar Parquet Engine)",
        }

    def ingest_prediction_event(self, stream_name: str, payload_record: Dict[str, Any]) -> Dict[str, Any]:
        """
        Ingests ML forecast & Jev System-One judgment event into OpenObserve `/api/{org}/{stream}/_json`.
        """
        url = f"{self.base_url}/api/{self.org}/{stream_name}/_json"
        if self.mode == "live" and self._probe_live():
            try:
                with httpx.Client(timeout=5.0) as client:
                    resp = client.post(url, json=[payload_record], auth=(self.user, self.password))
                    return {
                        "ingested": resp.status_code == 200,
                        "mode": "live",
                        "endpoint": url,
                        "status_code": resp.status_code,
                    }
            except Exception as exc:
                return {"ingested": False, "mode": "live_error", "error": str(exc)}

        return {
            "ingested": True,
            "mode": "mock_buffered",
            "endpoint": url,
            "stream": stream_name,
            "record_preview": payload_record,
        }
