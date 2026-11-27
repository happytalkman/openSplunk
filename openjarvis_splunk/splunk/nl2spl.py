"""
Natural Language to Splunk SPL (Search Processing Language) Generator.
Generates production-ready SPL queries including:
1. Base Timechart Aggregation SPL (`timechart span=1h`)
2. Native Splunk `predict` Kalman Filter SPL (`algorithm=LLP5/LLT future_timespan=... holdback=...`)
3. Native Splunk `anomalydetection` & IQR Outlier SPL (`anomalydetection method=iqr action=annotate`)
4. Splunk MLTK (`fit StateSpaceForecast` / `fit DensityFunction`) SPL
Includes strict RBAC security validation against destructive SPL commands.
"""

from __future__ import annotations

from typing import Any, Dict, List


FORBIDDEN_SPL_COMMANDS = {"delete", "outputlookup", "collect", "script", "sendemail"}


def validate_spl_safety(spl: str) -> bool:
    """Ensure no forbidden or destructive SPL commands are present."""
    tokens = [t.strip().lower() for t in spl.replace("|", " | ").split()]
    for forbidden in FORBIDDEN_SPL_COMMANDS:
        if forbidden in tokens:
            return False
    return True


def build_spl_bundle(intent: Dict[str, Any]) -> Dict[str, Any]:
    """
    Constructs a comprehensive set of Splunk SPL queries for the given analytical intent.
    """
    index_name = intent.get("index", "main")
    sourcetype = intent.get("sourcetype", "os:metrics")
    metric = intent.get("metric", "cpu_usage")
    horizon = int(intent.get("horizon_hours", 24))
    algo = intent.get("spl_algorithm", "LLP5")

    # Map metric to realistic Splunk aggregation expression (including realagin.tistory.com/38 5-tier SecOps logs)
    agg_map = {
        "cpu_usage": "avg(cpu_load_percent) as value",
        "mem_usage": "avg(mem_used_percent) as value",
        "error_rate": 'count(eval(status>=500 OR log_level="ERROR")) as value',
        "security_Threat_score": 'count(eval(action="failure" OR alert_severity="high")) as value',
        "pfsense_firewall_blocks": 'count(eval(action="block" OR rule_action="block")) as value',
        "ips_suricata_drops": 'count(eval(alert_action="drop" OR priority<=2)) as value',
        "ids_sguild_alerts": 'count(eval(searchmatch("Alert Received") OR priority<=2)) as value',
        "linux_auth_failures": 'count(eval(searchmatch("Failed password") OR searchmatch("Invalid user"))) as value',
        "nginx_waf_attacks": 'count(eval(status=403 OR searchmatch("ModSecurity") OR status>=500)) as value',
        "network_traffic_mbps": "avg(bytes_in_mbps) as value",
        "response_time_ms": "perc95(response_time_ms) as value",
        "disk_usage": "avg(disk_util_percent) as value",
    }
    agg_expr = agg_map.get(metric, f"avg({metric}) as value")

    # 1. Base Timechart SPL
    primary_spl = (
        f'index="{index_name}" sourcetype="{sourcetype}" earliest=-7d@h latest=now '
        f"| timechart span=1h {agg_expr}"
    )

    # 2. Native Splunk `predict` Command (Kalman Filter State-Space Forecasting)
    predict_spl = (
        f"{primary_spl} "
        f'| predict "value" as prediction algorithm={algo} '
        f"future_timespan={horizon} holdback=0 period=24 upper95=upper95 lower95=lower95"
    )

    # 3. Native Splunk `anomalydetection` + IQR Statistical Outlier SPL
    anomaly_spl = (
        f"{primary_spl} "
        f'| anomalydetection "value" method=iqr action=annotate '
        f"| eventstats avg(value) as mean_val, stdev(value) as std_val "
        f"| eval z_score=round((value-mean_val)/nullif(std_val,0), 2), "
        f'is_anomaly=if(abs(z_score)>2.8 OR isnotnull(probable_cause), 1, 0)'
    )

    # 4. Splunk Machine Learning Toolkit (MLTK) SPL
    mltk_spl = (
        f"{primary_spl} "
        f'| fit StateSpaceForecast "value" output_metadata=true '
        f"future_timespan={horizon} period=24 conf_interval=95 into app:jarvis_{metric}_model"
    )

    all_queries = [primary_spl, predict_spl, anomaly_spl, mltk_spl]
    is_safe = all(validate_spl_safety(q) for q in all_queries)

    return {
        "primary_spl": primary_spl,
        "predict_spl": predict_spl,
        "anomaly_spl": anomaly_spl,
        "mltk_spl": mltk_spl,
        "spl_algorithm": algo,
        "horizon_hours": horizon,
        "rbac_verified": is_safe,
        "explanation_kr": (
            f"Splunk '{index_name}' 인덱스({sourcetype})의 최근 7일(168시간) 시계열 로그를 1시간 단위로 집계한 뒤, "
            f"Kalman 필터 기반 `predict` 명령({algo}, 주기 24h, 향후 {horizon}시간) 및 `anomalydetection` IQR/Z-Score 결합 탐지를 수행합니다."
        ),
    }
