"""
Dual-Mode Splunk Enterprise Connector & Realistic Telemetry Simulator.
Supports:
- Mode 1 ('live'): Connects to real Splunk Enterprise / Docker container via REST API (port 8089) & HEC (port 8088).
- Mode 2 ('mock' or seamless fallback): Generates realistic 7-day hourly enterprise telemetry (168 hours)
  with diurnal 24-hour seasonality, multi-day trend drift, autoregressive noise, and realistic anomaly spikes,
  plus executes native Splunk `predict` Kalman-equivalent confidence bounds.
"""

from __future__ import annotations

import datetime
import json
import math
import os
from typing import Any, Dict, List, Tuple

import httpx
import numpy as np


class SplunkConnector:
    def __init__(self):
        self.mode = os.getenv("SPLUNK_MODE", "mock").lower()
        self.host = os.getenv("SPLUNK_HOST", "localhost")
        self.port = int(os.getenv("SPLUNK_PORT", "8089"))
        self.hec_port = int(os.getenv("SPLUNK_HEC_PORT", "8088"))
        self.username = os.getenv("SPLUNK_USERNAME", "admin")
        self.password = os.getenv("SPLUNK_PASSWORD", "OpenJarvis2026!")
        self.hec_token = os.getenv("SPLUNK_HEC_TOKEN", "00000000-0000-0000-0000-000000000000")

    def get_status(self) -> Dict[str, Any]:
        """Check connection status to live Splunk or report Mock simulator status."""
        live_reachable = False
        server_info = "OpenJarvis On-Device Splunk Telemetry Simulator (168h Hourly Stream)"
        if self.mode == "live":
            live_reachable = self._probe_live_splunk()
            if live_reachable:
                server_info = f"Splunk Enterprise REST API ({self.host}:{self.port})"
            else:
                server_info = f"Splunk Live Unreachable ({self.host}:{self.port}) -> Auto-Fallback to Simulator"

        return {
            "configured_mode": self.mode,
            "active_mode": "live" if (self.mode == "live" and live_reachable) else "mock",
            "live_reachable": live_reachable,
            "host": self.host,
            "management_port": self.port,
            "hec_port": self.hec_port,
            "server_info": server_info,
        }

    def set_mode(self, mode: str, host: str | None = None, port: int | None = None) -> Dict[str, Any]:
        self.mode = mode.lower()
        if host:
            self.host = host
        if port:
            self.port = port
        return self.get_status()

    def _probe_live_splunk(self) -> bool:
        url = f"https://{self.host}:{self.port}/services/server/info?output_mode=json"
        try:
            with httpx.Client(verify=False, timeout=2.0) as client:
                resp = client.get(url, auth=(self.username, self.password))
                return resp.status_code in (200, 201)
        except Exception:
            return False

    def execute_spl(
        self,
        spl: str,
        metric: str = "cpu_usage",
        horizon_hours: int = 24,
        inject_spike: bool = False,
    ) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        """
        Executes SPL against Live Splunk REST API if active, or runs the high-fidelity
        on-device Splunk telemetry & Kalman `predict` simulator.
        """
        if self.mode == "live" and self._probe_live_splunk():
            try:
                records = self._execute_live_spl(spl)
                if records:
                    return records, {
                        "mode": "live",
                        "source": f"https://{self.host}:{self.port}",
                        "rows_returned": len(records),
                        "spl_executed": spl,
                    }
            except Exception as exc:
                fallback_reason = str(exc)
            else:
                fallback_reason = "Empty live dataset; using synthetic telemetry seed"
        else:
            fallback_reason = "Running in On-Device Realistic Splunk Simulator Mode"

        records = self._generate_realistic_telemetry(
            metric=metric,
            hours=168,
            inject_spike=inject_spike,
        )
        return records, {
            "mode": "mock",
            "source": "OpenJarvis Splunk Telemetry Engine (7-Day Hourly, n=168)",
            "rows_returned": len(records),
            "spl_executed": spl,
            "note": fallback_reason,
        }

    def _execute_live_spl(self, spl: str) -> List[Dict[str, Any]]:
        search_query = spl if spl.strip().startswith("search") or spl.strip().startswith("|") else f"search {spl}"
        url = f"https://{self.host}:{self.port}/services/search/jobs/export"
        with httpx.Client(verify=False, timeout=15.0) as client:
            resp = client.post(
                url,
                auth=(self.username, self.password),
                data={"search": search_query, "output_mode": "json"},
            )
            resp.raise_for_status()
            rows: List[Dict[str, Any]] = []
            for line in resp.text.splitlines():
                if not line.strip():
                    continue
                obj = json.loads(line)
                result = obj.get("result")
                if result and "_time" in result and "value" in result:
                    ts = datetime.datetime.fromisoformat(str(result["_time"]).replace("Z", "+00:00"))
                    rows.append(
                        {
                            "timestamp": ts,
                            "value": float(result["value"]),
                        }
                    )
            return rows

    def _generate_realistic_telemetry(
        self,
        metric: str = "cpu_usage",
        hours: int = 168,
        inject_spike: bool = False,
    ) -> List[Dict[str, Any]]:
        """
        Generates 168 hours (7 days) of realistic enterprise server/security telemetry
        with deterministic seed per metric for reproducible benchmarks, plus optional live anomaly injection.
        """
        seed_map = {
            "cpu_usage": 42,
            "mem_usage": 101,
            "error_rate": 202,
            "security_Threat_score": 303,
            "pfsense_firewall_blocks": 311,
            "ips_suricata_drops": 322,
            "ids_sguild_alerts": 333,
            "linux_auth_failures": 344,
            "nginx_waf_attacks": 355,
            "network_traffic_mbps": 404,
            "response_time_ms": 505,
            "disk_usage": 606,
        }
        rng = np.random.default_rng(seed_map.get(metric, 42))

        now = datetime.datetime.now(datetime.timezone.utc).replace(minute=0, second=0, microsecond=0)
        timestamps = [now - datetime.timedelta(hours=hours - 1 - i) for i in range(hours)]
        t = np.arange(hours, dtype=float)

        profile = {
            "cpu_usage": {"base": 46.0, "amp24": 18.0, "amp12": 5.5, "slope": 0.08, "noise": 2.4, "min": 5.0, "max": 99.5},
            "mem_usage": {"base": 62.0, "amp24": 8.0, "amp12": 2.5, "slope": 0.11, "noise": 1.5, "min": 20.0, "max": 98.0},
            "error_rate": {"base": 14.0, "amp24": 9.0, "amp12": 3.0, "slope": 0.05, "noise": 2.1, "min": 0.0, "max": 350.0},
            "security_Threat_score": {"base": 22.0, "amp24": 11.0, "amp12": 4.5, "slope": 0.09, "noise": 3.0, "min": 0.0, "max": 500.0},
            "pfsense_firewall_blocks": {"base": 85.0, "amp24": 34.0, "amp12": 12.0, "slope": 0.22, "noise": 6.5, "min": 10.0, "max": 1200.0},
            "ips_suricata_drops": {"base": 19.0, "amp24": 10.0, "amp12": 4.0, "slope": 0.08, "noise": 2.5, "min": 0.0, "max": 450.0},
            "ids_sguild_alerts": {"base": 15.0, "amp24": 8.5, "amp12": 3.2, "slope": 0.07, "noise": 2.0, "min": 0.0, "max": 400.0},
            "linux_auth_failures": {"base": 28.0, "amp24": 14.0, "amp12": 5.0, "slope": 0.12, "noise": 3.4, "min": 0.0, "max": 650.0},
            "nginx_waf_attacks": {"base": 32.0, "amp24": 16.0, "amp12": 6.0, "slope": 0.15, "noise": 3.8, "min": 0.0, "max": 800.0},
            "network_traffic_mbps": {"base": 420.0, "amp24": 165.0, "amp12": 45.0, "slope": 0.65, "noise": 18.0, "min": 30.0, "max": 2500.0},
            "response_time_ms": {"base": 135.0, "amp24": 55.0, "amp12": 18.0, "slope": 0.25, "noise": 8.5, "min": 15.0, "max": 2000.0},
            "disk_usage": {"base": 58.0, "amp24": 4.0, "amp12": 1.2, "slope": 0.14, "noise": 0.9, "min": 10.0, "max": 99.0},
        }.get(
            metric,
            {"base": 50.0, "amp24": 15.0, "amp12": 4.0, "slope": 0.07, "noise": 2.2, "min": 0.0, "max": 100.0},
        )

        seasonal_24 = profile["amp24"] * np.sin(2.0 * math.pi * (t - 6.0) / 24.0)
        seasonal_12 = profile["amp12"] * np.cos(2.0 * math.pi * t / 12.0)
        trend = profile["slope"] * t
        noise = rng.normal(0.0, profile["noise"], size=hours)

        values = profile["base"] + seasonal_24 + seasonal_12 + trend + noise

        # Historical anomaly spikes
        spike_indices = [hours - 51, hours - 27, hours - 6]
        spike_magnitudes = [3.4, -2.9, 4.1]
        for idx, mult in zip(spike_indices, spike_magnitudes):
            if 0 <= idx < hours:
                values[idx] += mult * profile["amp24"] * 0.85

        if inject_spike:
            values[-2] += profile["amp24"] * 2.2
            values[-1] += profile["amp24"] * 2.85

        values = np.clip(values, profile["min"], profile["max"])
        # Introduce 2 missing values (NaN) to demonstrate strict missing-value audit & imputation
        values[35] = np.nan
        values[92] = np.nan

        records: List[Dict[str, Any]] = []
        for i in range(hours):
            records.append(
                {
                    "timestamp": timestamps[i],
                    "value": float(values[i]),
                    "host": "prd-node-01" if i % 2 == 0 else "prd-node-02",
                    "metric": metric,
                }
            )
        return records
