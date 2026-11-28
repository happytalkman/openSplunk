"""
Unit & Integration Tests for OpenJarvis + Splunk Platform:
1. OpenJarvis 5-Primitive Architecture & RBAC Policy Verification
2. Natural Language -> Splunk SPL (`predict`, `anomalydetection`, `MLTK`) Generation
3. Strict ML Best Practices Verification (Missing value imputation, Chronological split, Model comparison, 95% CI)
4. Real-Time Multi-Layered Anomaly Detection (Z-Score + Splunk IQR + IsolationForest)
"""

from __future__ import annotations

from openjarvis_splunk.server import gemini_voice, jarvis_agent
from openjarvis_splunk.splunk.nl2spl import validate_spl_safety

# Keep unit tests deterministic and fast offline without outbound Gemini HTTP timeouts
gemini_voice.llm_engine_mode = "local_deterministic"


def test_nl2spl_and_rbac_safety() -> None:
    res = jarvis_agent.process_voice_command(
        "자비스, 서버 CPU 사용률 추이를 분석하고 향후 24시간 부하 예측과 이상 징후를 브리핑해줘",
        synthesize_neural_audio=False,
    )
    spl = res["spl"]
    assert "predict" in spl["predict_spl"]
    assert "anomalydetection" in spl["anomaly_spl"]
    assert "StateSpaceForecast" in spl["mltk_spl"]
    assert spl["rbac_verified"] is True
    assert validate_spl_safety("index=main | delete") is False

    # Verify OpenObserve DataFusion SQL, VRL, and PromQL compiler
    oo = res["openobserve"]
    assert oo is not None
    assert "histogram(_timestamp" in oo["datafusion_sql"]
    assert "OVER (ORDER BY zo_sql_key" in oo["anomaly_sql"]
    assert "openjarvis-openobserve-sentinel" in oo["vrl_script"]
    assert oo["rbac_verified"] is True
    assert res["openobserve_execution"]["prediction_ingestion"]["ingested"] is True


def test_ml_forecasting_best_practices() -> None:
    res = jarvis_agent.process_voice_command(
        "자비스, 메모리 사용량 향후 48시간 예측해줘",
        override_horizon=48,
        synthesize_neural_audio=False,
    )
    ml = res["ml_forecast"]

    # 1. Missing value audit check
    assert ml["missing_value_audit"]["null_count"] == 2
    assert ml["missing_value_audit"]["total_rows"] == 168

    # 2. Chronological split check
    split = ml["chronological_split"]
    assert split["strict_pre_split_scaling"] is True
    assert split["train_samples"] > split["validation_samples"] > 0

    # Verify 3. Multi-model comparison & 95% CI check (including Jarvis_SuperEnsemble_Stack)
    models = ml["models"]
    assert "Baseline_SeasonalNaive" in models
    assert "Splunk_Kalman_LLP5" in models
    assert "Ridge_Harmonic_Forecaster" in models
    assert "RandomForest_Lag_Forecaster" in models
    assert "Jarvis_SuperEnsemble_Stack" in models

    selected = ml["selected_model"]
    assert len(models[selected]["rmse_95_ci"]) == 2
    assert len(ml["future_forecast"]) == 48

    # 4. v4.0 Split-Conformal Prediction & Tabular CUSUM / Spectral SNR checks
    cp = ml["conformal_prediction"]
    assert cp["q95_radius"] >= cp["q80_radius"] > 0
    assert cp["empirical_coverage_95_pct"] >= 80.0
    assert cp["winkler_interval_score"] > 0
    assert "p10" in ml["future_forecast"][0] and "p90" in ml["future_forecast"][0]

    cps = ml["change_point_and_spectral"]
    assert len(cps["cusum_series"]) == 48
    assert cps["spectral_snr_db"] > 0

    # 5. v5.0 Tukey HSD Statistical Significance Tiering & Exact Marginal Shapley (SHAP) Attribution
    assert "tukey_hsd_threshold" in ml and ml["tukey_hsd_threshold"] > 0
    assert models[selected]["statistical_tier"] == "Tier 1 (Top Equivalent)"
    assert "tukey_q_stat" in models[selected]
    shap = ml["shapley_explanation"]
    assert len(shap["attributions"]) == 8
    assert "shap_value" in shap["attributions"][0]

    # 6. v6.0 PSI, 1D Wasserstein Drift & Continuous Ranked Probability Score (CRPS)
    dps = ml["drift_and_proper_scoring"]
    assert dps["psi_score"] >= 0.0
    assert dps["wasserstein_distance"] >= 0.0
    assert dps["crps_score"] > 0.0

    # 7. v7.0 Rescaled-Range Hurst Exponent & Sample Entropy Fractal Dynamics + v8.0 FFT Periodogram
    fd = ml["fractal_dynamics"]
    assert 0.0 < fd["hurst_exponent"] < 1.0
    assert fd["sample_entropy_bits"] >= 0.0
    assert 0.0 < fd["intrinsic_forecastability_pct"] <= 100.0
    assert len(cps["periodogram_bins"]) == 8
    assert cps["periodogram_bins"][3]["period_hours"] == 24
    wc = ml["wavelet_and_chaos"]
    assert len(wc["wavelet_energy_spectrum"]) == 4
    assert "maximal_lyapunov_exponent" in wc


def test_realtime_anomaly_detection_and_voice_briefing() -> None:
    res = jarvis_agent.process_voice_command(
        "자비스, 웹 서비스 500 에러 급증 이상 징후를 탐지하고 브리핑해줘",
        inject_anomaly_spike=True,
        synthesize_neural_audio=False,
    )
    anom = res["anomaly_detection"]
    assert anom["total_anomalies"] >= 2
    assert anom["critical_count"] >= 1
    assert anom["risk_level"] in ("WARNING", "CRITICAL")
    assert "보스" in res["voice_briefing"]
    assert res["learning_summary"]["total_queries"] >= 1

    # Verify Jev System-One Predictive Judgment (Choice, Score, Noul, Entropy, Cost-Loss Utility)
    jev = res["jev_judgment"]
    assert jev is not None
    assert "recommended_action" in jev["choices"]
    assert "operational_severity" in jev["scores"]
    assert "sla_breach_imminent" in jev["nouls"]
    assert 0.0 <= jev["nouls"]["sla_breach_imminent"]["noul"] <= 1.0
    assert 0.0 <= jev["scores"]["operational_severity"]["score"] <= 10.0
    assert jev["uncertainty_quantification"]["shannon_entropy_bits"] >= 0.0
    assert jev["cost_benefit_analysis"]["net_expected_value_saved_krw"] > 0
    assert jev["cost_benefit_analysis"]["roda_roi_pct"] > 0
    assert len(jev["pareto_frontier"]) == 4
    assert any(p["pareto_optimal"] for p in jev["pareto_frontier"])
    assert "contextual_bandit" in jev
    assert len(jev["contextual_bandit"]["arms"]) == 4
    assert 0.0 <= jev["contextual_bandit"]["expected_calibration_error_ece"] <= 1.0
    evt = jev["tail_risk_evt"]
    assert evt["cvar_99_expected_shortfall_krw"] > evt["var_99_unmitigated_krw"] > 0
    assert 0.0 < evt["kelly_optimal_allocation_fraction"] <= 1.0
    gte = jev["game_theoretic_equilibrium"]
    assert gte["minimax_defense_survival_pct"] > 0.0
    assert len(gte["attacker_best_response_mixed"]) == 4
    mkc = jev["markov_kill_chain"]
    assert mkc["next_tactic_probability"] > 0.0
    assert len(mkc["state_posterior_distribution"]) == 5
    pomdp = jev["pomdp_planner"]
    assert pomdp["optimal_q_value_m_krw"] > 0.0
    assert len(pomdp["q_table"]) == 4

    # Verify realagin.tistory.com/38 5-Tier Integrated Security Log Architecture (pfSense, IPS, Sguild IDS, auth.log, Nginx)
    sguild_res = jarvis_agent.process_voice_command(
        "자비스, Security Onion Sguild IDS의 Alert Received 침입 탐지 로그를 syslog-ng로 조회하고 공격 급증을 예측해줘",
        inject_anomaly_spike=True,
        synthesize_neural_audio=False,
    )
    assert sguild_res["intent"]["index"] == "ids_sguild"
    assert sguild_res["intent"]["metric"] == "ids_sguild_alerts"
    assert sguild_res["secops_topology"]["total_pipeline_tiers"] == 5
    assert "sguild.log" in sguild_res["secops_topology"]["configs"]["syslog_ng_conf"]
    assert "/var/log/auth.log" in sguild_res["secops_topology"]["configs"]["inputs_conf"]
    assert len(sguild_res["secops_kill_chain"]["kill_chain_stages"]) == 5
    kc = sguild_res["secops_kill_chain"]
    assert "XDP_DROP" in kc["xdp_ebpf_c"]
    assert "sequence by source.ip" in kc["elastic_eql"]
    assert "GlobalNetworkPolicy" in kc["k8s_calico_yaml"]
    assert len(kc["compliance_controls"]) == 4
    assert len(kc["d3fend_countermeasures"]) == 5
    assert kc["ocsf_event"]["class_uid"] == 2004
    assert "fail2ban-client" in kc["ansible_playbook_yaml"]
    assert "forbid" in kc["cedar_policy"]
    assert "TracingPolicy" in kc["cilium_tetragon_yaml"]
    assert kc["aws_wafv2_json"]["Priority"] == 1
    assert "NetControl::drop_address" in kc["zeek_script"]
    assert "groupBy" in kc["crowdstrike_fql"]
    assert "package openjarvis" in kc["opa_rego_policy"]
    assert "AuthorizationPolicy" in kc["istio_authz_yaml"]

    # Verify SOAR Automated Playbook Executor & Kali Red-Team 5-Tier Simulator
    from openjarvis_splunk.server import soar_executor

    soar_res = soar_executor.execute_playbook("PFSENSE_EASYRULE_BLOCK_AND_SURICATA_DROP")
    assert soar_res["status"] == "EXECUTED_VERIFIED"
    assert len(soar_res["commands_executed"]) >= 2

    kali_sim = soar_executor.simulate_kali_redteam_campaign()
    assert kali_sim["tiers_triggered"] == 5
    assert len(kali_sim["events"]) == 5

    # Verify Counterfactual What-If Mitigation & Multi-Turn Conversational Context Inheritance
    cf = sguild_res["jev_judgment"]["counterfactual_simulation"]
    assert cf["post_soar_sla_breach_prob"] < cf["pre_soar_sla_breach_prob"]
    assert len(cf["mitigated_forecast_curve"]) == 24

    followup_res = jarvis_agent.process_voice_command(
        "그럼 향후 48시간으로 늘려서 다시 예측해줘",
        synthesize_neural_audio=False,
    )
    assert followup_res["intent"]["metric"] == "ids_sguild_alerts"
    assert followup_res["intent"]["horizon_hours"] == 48

    # Verify 5-Tier Lead-Lag Cross-Correlation, Granger F-test, Transfer Entropy & Universal Sigma YAML Rule Generator + Global 8-Tier Posture Matrix
    cs = followup_res["causal_sigma"]
    assert cs is not None
    assert len(cs["cross_tier_correlations"]) == 5
    assert "granger_f_stat" in cs["cross_tier_correlations"][0]
    assert cs["cross_tier_correlations"][0]["transfer_entropy_bits"] > 0.0
    assert "detection:" in cs["sigma_rule_yaml"]
    assert "selection_sguild:" in cs["sigma_rule_yaml"]
    assert len(followup_res["global_posture"]["tiers"]) == 8

    # Verify STL Seasonal-Trend-Residual Decomposition, Durbin-Watson Residual Diagnostics, and Voice-Triggered Auto-SOAR
    assert len(followup_res["ml_forecast"]["seasonal_decomposition"]) == 48
    assert "durbin_watson" in followup_res["ml_forecast"]["residual_diagnostics"]

    voice_soar_res = jarvis_agent.process_voice_command(
        "자비스, pfSense 방화벽 공격자 IP 즉시 차단하고 자동 방어 플레이북 실행해줘",
        inject_anomaly_spike=True,
        synthesize_neural_audio=False,
    )
    assert voice_soar_res["intent"]["auto_execute_soar"] is True
    assert voice_soar_res["auto_soar_result"]["status"] == "EXECUTED_VERIFIED"


def _run_coro_sync(coro):
    try:
        while True:
            coro.send(None)
    except StopIteration as stop:
        return stop.value


def test_v3_persistence_ingestor_soar_rollback_and_jev_feedback() -> None:
    import tempfile
    from pathlib import Path

    from openjarvis_splunk.core.storage import SentinelStateStore
    from openjarvis_splunk.ml.jev_judgment import JevJudgmentEngine
    from openjarvis_splunk.splunk.log_ingestor import parse_batch_logs, parse_raw_security_log
    from openjarvis_splunk.splunk.soar_responder import SoarPlaybookExecutor
    from openjarvis_splunk.server import (
        JevFeedbackRequest,
        RawLogIngestRequest,
        SoarExecuteRequest,
        execute_soar_playbook,
        get_system_status,
        ingest_logs,
        rollback_soar_playbook,
        submit_jev_feedback,
    )

    # 1. Isolated SQLite WAL persistence verification
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_db = Path(tmpdir) / "test_sentinel.db"
        store = SentinelStateStore(db_path=tmp_db)

        raw_samples = [
            "Nov 27 16:20:11 pfSense filterlog[21845]: 5,,,1000000103,em0,match,block,in,4,0x0,,64,51822,0,none,6,tcp,60,203.0.113.45,192.168.10.80,54322,22,0,S",
            "Nov 27 16:20:15 pfSense suricata[31204]: [1:2010935:3] ET SCAN Kali Nmap Aggressive Scan [Priority: 1] {TCP} 203.0.113.45:49211 -> 192.168.10.80:1433 [Action: Drop]",
            "Nov 27 16:20:19 sec-onion sguild: pid(1142) Alert Received: 0 1 exploit sec-onion-eth1 {2026-11-27 07:20:19} 1 48999 {ET EXPLOIT Remote Command Execution} 203.0.113.45 192.168.10.80 6 58112 80",
            "Nov 27 16:20:23 ubuntu-web-dmz-01 sshd[19482]: Failed password for invalid user root from 203.0.113.45 port 54918 ssh2",
            '203.0.113.45 - - [27/Nov/2026:16:20:28 +0900] "GET /login.php?id=1%27%20UNION%20SELECT%201-- HTTP/1.1" 403 548 "-" "sqlmap/1.7.2" [ModSecurity Rule 942100 SQL Injection Blocked]',
        ]
        parsed = parse_batch_logs(raw_samples)
        assert len(parsed) == 5
        assert parsed[0]["splunk_index"] == "fw_pfsense" and parsed[0]["dst_port"] == 22
        assert parsed[1]["splunk_index"] == "ips_suricata" and parsed[1]["action"] == "drop"
        assert parsed[2]["splunk_index"] == "ids_sguild" and parsed[2]["severity"] == "CRITICAL"
        assert parsed[3]["splunk_index"] == "linux_audit" and parsed[3]["src_ip"] == "203.0.113.45"
        assert parsed[4]["splunk_index"] == "web_nginx" and parsed[4]["action"] == "waf_block"

        saved_n = store.save_ingested_logs(parsed)
        assert saved_n == 5
        counts = store.get_ingested_tier_counts()
        assert counts["total_ingested"] == 5
        assert counts["top_attackers"][0]["touched_tiers"] == 5

        # Jev Online RLCD Brier calibration feedback
        jev_local = JevJudgmentEngine(store=store)
        cal = jev_local.record_feedback("tr-001", "ids_sguild_alerts", 0.35, 1, "True incident confirmed")
        assert cal["feedback_count"] == 1
        assert cal["brier_score"] > 0.0
        assert cal["calibration_logit_shift"] > 0.0

        # SOAR execute + rollback persistence across re-instantiation
        soar_local = SoarPlaybookExecutor(store=store)
        pb = soar_local.execute_playbook("PFSENSE_EASYRULE_BLOCK_AND_SURICATA_DROP", target_ip="203.0.113.45")
        exec_id = pb["execution_id"]

        soar_reloaded = SoarPlaybookExecutor(store=store)
        rolled = soar_reloaded.rollback_playbook(exec_id)
        assert rolled is not None
        assert rolled["status"] == "ROLLED_BACK"
        assert any("easyrule unblock" in c for c in rolled["rollback_commands"])

        db_stats = store.get_db_stats()
        assert db_stats["wal_enabled"] is True
        assert db_stats["table_counts"]["ingested_logs"] == 5
        assert db_stats["table_counts"]["soar_audit_log"] == 1
        assert db_stats["table_counts"]["jev_feedback"] == 1

    # 2. Verify v3.0 async FastAPI endpoint handlers directly (no TestClient hang)
    async def _verify_async_handlers() -> None:
        st = await get_system_status()
        assert "storage" in st and st["storage"]["wal_enabled"] is True
        assert "jev_calibration" in st

        ing = await ingest_logs(
            RawLogIngestRequest(
                raw_text=parse_raw_security_log("sshd: Failed password for root from 198.51.100.77 port 2222 ssh2")["raw_log"]
            )
        )
        assert ing["ingested_count"] == 1

        soar_exec = await execute_soar_playbook(SoarExecuteRequest(action_code="AUTO_SCALE_OUT_NODES", target_ip="10.0.0.5"))
        assert soar_exec["status"] == "EXECUTED_VERIFIED"

        soar_undo = await rollback_soar_playbook(soar_exec["execution_id"])
        assert soar_undo["status"] == "ROLLED_BACK"

        fb = await submit_jev_feedback(
            JevFeedbackRequest(trace_id="test-v3", metric="cpu_usage", predicted_prob=0.8, actual_outcome=1)
        )
        assert fb["status"] == "recorded"
        assert fb["calibration"]["feedback_count"] >= 1

        # v4.0 STIX 2.1, Suricata Inline Rule, Splunk HEC & OpenObserve Bulk JSON endpoints
        from openjarvis_splunk.server import (
            export_stix21_bundle,
            openobserve_bulk_json_ingest,
            splunk_hec_collector,
        )

        stix = await export_stix21_bundle()
        assert stix["type"] == "bundle" and stix["spec_version"] == "2.1"
        assert len(stix["objects"]) >= 4

        hec_res = await splunk_hec_collector(
            {"event": "Nov 28 07:00:01 pfSense suricata[31204]: [1:2010935:3] ET SCAN {TCP} 203.0.113.88:49211 -> 192.168.10.80:1433 [Action: Drop]", "index": "ips_suricata"}
        )
        assert hec_res["code"] == 0 and hec_res["ingested_count"] == 1

        oo_res = await openobserve_bulk_json_ingest(
            "ids_sguild_alerts",
            [{"message": "Nov 28 07:00:05 sec-onion sguild: pid(1142) Alert Received: 0 1 exploit sec-onion-eth1 {2026-11-28 07:00:05} 1 48999 {ET EXPLOIT} 203.0.113.88 192.168.10.80 6 58112 80"}],
        )
        assert oo_res["code"] == 200 and oo_res["status"][0]["successful"] == 1

        # v5.0 OTLP/HTTP /v1/logs & Prometheus /metrics endpoints
        from openjarvis_splunk.server import (
            otlp_http_logs_ingest,
            prometheus_metrics_exporter,
        )

        otlp_res = await otlp_http_logs_ingest(
            {
                "resourceLogs": [
                    {
                        "scopeLogs": [
                            {
                                "logRecords": [
                                    {
                                        "body": {
                                            "stringValue": "Nov 28 08:30:00 ubuntu-web-dmz-01 sshd[19482]: Failed password for invalid user root from 198.51.100.44 port 54918 ssh2"
                                        }
                                    }
                                ]
                            }
                        ]
                    }
                ]
            }
        )
        assert otlp_res["ingested_count"] == 1

        prom_text = await prometheus_metrics_exporter()
        assert "openjarvis_queries_total" in prom_text
        assert "openjarvis_ingested_logs_total" in prom_text

        # v6.0 OpenAPI 3.1.0 & 18-Target Multi-SIEM/eBPF/IaC synthesis check
        from openjarvis_splunk.server import get_openapi_spec

        openapi = await get_openapi_spec()
        assert "openapi" in openapi and "/api/command" in openapi["paths"]

        from openjarvis_splunk.server import (
            deep_diagnostic_health_probe,
            run_enterprise_benchmark_suite,
        )

        bench = await run_enterprise_benchmark_suite()
        assert bench["metrics_evaluated"] == 7
        assert bench["mean_conformal_coverage_pct"] >= 80.0

        deep_h = await deep_diagnostic_health_probe()
        assert deep_h["status"] == "HEALTHY_SOVEREIGN_V10"
        assert deep_h["compiler_targets_ready"] == 30

    _run_coro_sync(_verify_async_handlers())
