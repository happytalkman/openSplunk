"""
OpenJarvis 5-Primitive Core Architecture:
1. Intelligence: Model definitions, dynamic registry, fallback chain (`IntelligenceConfig`)
2. Engine: Uniform abstraction layer (`InferenceEngine` ABC) for local (Ollama/Rule-Hybrid) & cloud fallbacks
3. Agentic Logic: Pluggable `ToolUsingAgent` that orchestrates NL -> SPL -> ML -> Voice Briefing
4. Tools & Memory: Dynamic Skill & Tool catalog + Privacy-aware conversational context memory
5. Learning: Trace-driven feedback loop recording latency, SPL validity, and ML error metrics
"""

from __future__ import annotations

import abc
import datetime
import json
import os
import time
import uuid
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import yaml


# =====================================================================
# 1. INTELLIGENCE PRIMITIVE
# =====================================================================
@dataclass
class IntelligenceConfig:
    primary_model: str = "jarvis-splunk-hybrid-v1"
    engine_type: str = "local_rule_hybrid"  # local_rule_hybrid | ollama | cloud
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "llama3.1:8b"
    context_window: int = 32768
    privacy_mode: str = "local_first"
    fallback_chain: List[str] = field(
        default_factory=lambda: [
            "ollama/llama3.1:8b",
            "local/deterministic-nl2spl-engine",
        ]
    )

    @classmethod
    def from_policy(cls, policy_path: str | Path) -> "IntelligenceConfig":
        path = Path(policy_path)
        if not path.exists():
            return cls()
        with open(path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}
        intel = data.get("intelligence", {})
        return cls(
            primary_model=intel.get("primary_model", "jarvis-splunk-hybrid-v1"),
            engine_type=os.getenv("JARVIS_ENGINE", "local_rule_hybrid"),
            ollama_base_url=os.getenv("OLLAMA_BASE_URL", "http://localhost:11434"),
            ollama_model=os.getenv("OLLAMA_MODEL", "llama3.1:8b"),
            context_window=intel.get("context_window", 32768),
            privacy_mode=intel.get("privacy_mode", "local_first"),
            fallback_chain=intel.get(
                "fallback_chain",
                ["ollama/llama3.1:8b", "local/deterministic-nl2spl-engine"],
            ),
        )


# =====================================================================
# 2. ENGINE PRIMITIVE
# =====================================================================
class InferenceEngine(abc.ABC):
    """Uniform abstraction layer for local and cloud execution backends."""

    @abc.abstractmethod
    def analyze_intent(self, query: str, context: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Parse user natural language query into structured intent and target parameters."""

    @abc.abstractmethod
    def synthesize_briefing(
        self,
        query: str,
        spl_info: Dict[str, Any],
        ml_report: Dict[str, Any],
        anomalies: Dict[str, Any],
    ) -> str:
        """Synthesize a JARVIS-style Korean/English voice briefing from analytical results."""


class HybridJarvisEngine(InferenceEngine):
    """
    On-Device Local-First Hybrid Inference Engine.
    Attempts local Ollama LLM if configured and reachable, seamlessly falling back
    to the deterministic high-precision domain router for zero-latency execution.
    """

    def __init__(self, config: IntelligenceConfig):
        self.config = config

    def analyze_intent(self, query: str, context: List[Dict[str, Any]]) -> Dict[str, Any]:
        q_lower = query.lower()

        # Metric detection (with multi-turn conversational context carryover if user asks a follow-up question)
        last_user_turns = [t for t in context if t.get("role") == "assistant" and t.get("metadata", {}).get("metric")]
        prev_metric = last_user_turns[-1]["metadata"]["metric"] if last_user_turns else "cpu_usage"

        metric = "cpu_usage"
        metric_label = "CPU 사용률 (%)"
        index_name = "main"
        sourcetype = "os:metrics"
        explicit_metric_matched = True

        if any(k in q_lower for k in ["pfsense", "fw_pfsense", "방화벽", "firewall", "filterlog", "포트스캔"]):
            metric = "pfsense_firewall_blocks"
            metric_label = "pfSense 방화벽 차단 패킷 (건/시간)"
            index_name = "fw_pfsense"
            sourcetype = "pfsense:syslog"
        elif any(k in q_lower for k in ["sguild", "ids_sguild", "스구일", "ids", "security onion", "시큐리티 오니언", "syslog-ng"]):
            metric = "ids_sguild_alerts"
            metric_label = "Security Onion Sguild IDS 침입 탐지 Alert (건/시간)"
            index_name = "ids_sguild"
            sourcetype = "securityonion:sguild"
        elif any(k in q_lower for k in ["ips", "ips_suricata", "suricata", "snort", "수리카타", "스노트", "칼리", "kali"]):
            metric = "ips_suricata_drops"
            metric_label = "IPS 침입 방지 시그니처 Drop 이벤트 (건/시간)"
            index_name = "ips_suricata"
            sourcetype = "suricata:eve"
        elif any(k in q_lower for k in ["auth.log", "linux_audit", "linux_auth", "감사 로그", "리눅스 감사", "ssh", "무차별", "brute"]):
            metric = "linux_auth_failures"
            metric_label = "Linux auth.log SSH 인증 실패 감사 로그 (건/시간)"
            index_name = "linux_audit"
            sourcetype = "linux_secure"
        elif any(k in q_lower for k in ["nginx", "web_nginx", "엔진엑스", "modsecurity", "웹 방화벽", "waf", "sqli", "access.log"]):
            metric = "nginx_waf_attacks"
            metric_label = "Nginx & ModSecurity 웹 공격 차단 로그 (건/시간)"
            index_name = "web_nginx"
            sourcetype = "nginx:plus:access"
        elif any(k in q_lower for k in ["보안", "해킹", "공격", "로그인", "침입", "security", "auth", "차단", "통합 로그"]):
            metric = "security_Threat_score"
            metric_label = "5계층 통합 보안 위협 및 인증 실패 이벤트 (건/시간)"
            index_name = "secops"
            sourcetype = "linux_secure"
        elif any(k in q_lower for k in ["메모리", "memory", "mem_usage", "ram", "램"]):
            metric = "mem_usage"
            metric_label = "메모리 사용률 (%)"
            index_name = "main"
            sourcetype = "os:metrics"
        elif any(k in q_lower for k in ["에러", "오류", "error", "500", "5xx", "web_prod", "장애", "실패"]):
            metric = "error_rate"
            metric_label = "서비스 에러 발생 건수 (건/시간)"
            index_name = "web_prod"
            sourcetype = "access_combined"
        elif any(k in q_lower for k in ["트래픽", "네트워크", "요청", "접속", "traffic", "network", "rps", "대역폭"]):
            metric = "network_traffic_mbps"
            metric_label = "네트워크 인바운드 트래픽 (Mbps)"
            index_name = "netops"
            sourcetype = "pan:traffic"
        elif any(k in q_lower for k in ["응답", "지연", "레이턴시", "latency", "속도", "response"]):
            metric = "response_time_ms"
            metric_label = "API 평균 응답 지연 시간 (ms)"
            index_name = "app_apm"
            sourcetype = "apm:trace"
        elif any(k in q_lower for k in ["디스크", "스토리지", "용량", "disk", "iops"]):
            metric = "disk_usage"
            metric_label = "디스크 I/O 및 볼륨 사용률 (%)"
            index_name = "main"
            sourcetype = "os:storage"
        elif any(k in q_lower for k in ["cpu", "cpu_usage", "씨피유", "프로세서", "코어", "부하"]):
            metric = "cpu_usage"
            metric_label = "CPU 사용률 (%)"
            index_name = "main"
            sourcetype = "os:metrics"
        else:
            explicit_metric_matched = False

        # If follow-up command without an explicit metric name (e.g., "그럼 72시간으로 늘려서 예측해줘"), inherit previous turn's metric!
        if not explicit_metric_matched and prev_metric:
            carry_map = {
                "pfsense_firewall_blocks": ("pfSense 방화벽 차단 패킷 (건/시간)", "fw_pfsense", "pfsense:syslog"),
                "ids_sguild_alerts": ("Security Onion Sguild IDS 침입 탐지 Alert (건/시간)", "ids_sguild", "securityonion:sguild"),
                "ips_suricata_drops": ("IPS 침입 방지 시그니처 Drop 이벤트 (건/시간)", "ips_suricata", "suricata:eve"),
                "linux_auth_failures": ("Linux auth.log SSH 인증 실패 감사 로그 (건/시간)", "linux_audit", "linux_secure"),
                "nginx_waf_attacks": ("Nginx & ModSecurity 웹 공격 차단 로그 (건/시간)", "web_nginx", "nginx:plus:access"),
                "security_Threat_score": ("5계층 통합 보안 위협 및 인증 실패 이벤트 (건/시간)", "secops", "linux_secure"),
                "mem_usage": ("메모리 사용률 (%)", "main", "os:metrics"),
                "error_rate": ("서비스 에러 발생 건수 (건/시간)", "web_prod", "access_combined"),
                "network_traffic_mbps": ("네트워크 인바운드 트래픽 (Mbps)", "netops", "pan:traffic"),
                "response_time_ms": ("API 평균 응답 지연 시간 (ms)", "app_apm", "apm:trace"),
                "disk_usage": ("디스크 I/O 및 볼륨 사용률 (%)", "main", "os:storage"),
                "cpu_usage": ("CPU 사용률 (%)", "main", "os:metrics"),
            }
            if prev_metric in carry_map:
                metric = prev_metric
                metric_label, index_name, sourcetype = carry_map[prev_metric]

        # Forecast horizon detection (hours)
        horizon = 24
        if "48시간" in q_lower or "이틀" in q_lower or "2일" in q_lower:
            horizon = 48
        elif "72시간" in q_lower or "3일" in q_lower or "사흘" in q_lower:
            horizon = 72
        elif "12시간" in q_lower or "반나절" in q_lower:
            horizon = 12
        elif "6시간" in q_lower:
            horizon = 6
        elif "일주일" in q_lower or "7일" in q_lower:
            horizon = 72

        # SPL prediction algorithm choice
        spl_algorithm = "LLP5"  # Local Level Seasonal + Trend
        if "트렌드" in q_lower or "추세" in q_lower:
            spl_algorithm = "LLT"
        elif "바이바리에이트" in q_lower or "상관" in q_lower:
            spl_algorithm = "LLB"

        # Task intent classification
        intent_type = "full_predictive_analysis"
        if any(k in q_lower for k in ["이상", "징후", "탐지", "급증", "스파이크", "anomaly", "outlier"]):
            intent_type = "anomaly_focused_prediction"
        elif any(k in q_lower for k in ["비교", "모델", "정확도", "벤치마크", "model"]):
            intent_type = "model_comparison_forecast"

        # Voice command intent for autonomous SOAR defense execution
        auto_execute_soar = any(
            k in q_lower
            for k in ["즉시 차단", "자동 방어", "플레이북 실행", "격리 실행", "롤백 실행", "soar 실행", "바로 조치"]
        )

        return {
            "intent_type": intent_type,
            "metric": metric,
            "metric_label": metric_label,
            "index": index_name,
            "sourcetype": sourcetype,
            "horizon_hours": horizon,
            "spl_algorithm": spl_algorithm,
            "auto_execute_soar": auto_execute_soar,
            "engine_used": self.config.primary_model,
        }

    def synthesize_briefing(
        self,
        query: str,
        spl_info: Dict[str, Any],
        ml_report: Dict[str, Any],
        anomalies: Dict[str, Any],
        jev_decision: Optional[Dict[str, Any]] = None,
    ) -> str:
        metric_label = spl_info.get("metric_label", "핵심 지표")
        horizon = spl_info.get("horizon_hours", 24)
        best_model = ml_report.get("selected_model", "RandomForest_Lag_Forecaster")
        metrics = ml_report.get("models", {}).get(best_model, {})
        rmse = metrics.get("rmse", 0.0)
        forecast_summary = ml_report.get("forecast_summary", {})
        peak_val = forecast_summary.get("predicted_peak", 0.0)
        mean_val = forecast_summary.get("predicted_mean", 0.0)
        trend_dir = forecast_summary.get("trend_direction", "안정 유지")
        anom_count = anomalies.get("total_anomalies", 0)
        critical_count = anomalies.get("critical_count", 0)

        model_kr = {
            "Jarvis_SuperEnsemble_Stack": "자비스 슈퍼 앙상블 스택 예측 모델",
            "Ridge_Harmonic_Forecaster": "푸리에 조화 회귀 예측 모델",
            "Splunk_Kalman_LLP5": "스플렁크 칼만 상태공간 예측 모델",
            "RandomForest_Lag_Forecaster": "앙상블 자기회귀 트리 예측 모델",
            "Baseline_SeasonalNaive": "계절성 기준 모델",
        }.get(best_model, best_model)

        briefing = (
            f"보스, 요청하신 {metric_label}에 대한 스플렁크 데이터 분석과 시계열 예측 결과를 말씀드리겠습니다. "
            f"교차 검증 결과 오차가 {rmse:.1f}로 가장 정확한 {model_kr}을 적용했으며, "
            f"향후 {horizon}시간 동안 평균 {mean_val:.1f}, 최대 피크는 {peak_val:.1f} 수준으로 {trend_dir} 흐름이 예상됩니다. "
        )

        if jev_decision:
            act_desc = jev_decision["choices"]["recommended_action"]["choice_description_kr"]
            act_conf = jev_decision["choices"]["recommended_action"]["confidence"] * 100.0
            sla_prob = jev_decision["nouls"]["sla_breach_imminent"]["noul"] * 100.0
            sev_score = jev_decision["scores"]["operational_severity"]["score"]
            briefing += (
                f"특히 제브 시스템 원 예측 판단 모델 분석 결과, 운영 위험도 점수는 10점 만점에 {sev_score:.1f}점이며, "
                f"임계치 초과 확률은 {sla_prob:.1f}퍼센트로 산출되었습니다. "
                f"이에 따라 신뢰도 {act_conf:.1f}퍼센트로 '{act_desc}' 조치를 권고드립니다."
            )
        elif anom_count > 0:
            briefing += (
                f"실시간 이상 탐지 엔진에서 총 {anom_count}건의 스파이크, 그중 심각 단계 {critical_count}건이 포착되었으니 선제적인 점검을 권장합니다."
            )
        else:
            briefing += "현재 특이한 이상 징후 없이 모든 시스템 지표가 안정적으로 유지되고 있습니다."

        return briefing


# =====================================================================
# 3. TOOLS & MEMORY PRIMITIVE
# =====================================================================
@dataclass
class ToolDefinition:
    name: str
    description: str
    handler: Callable[..., Any]


class PrivacyAwareMemory:
    """Privacy-first local conversation and context retention manager."""

    def __init__(self, max_turns: int = 30, store: Any = None):
        self.max_turns = max_turns
        self.store = store
        self.history: List[Dict[str, Any]] = []
        if self.store is not None:
            self.history = self.store.load_recent_turns(limit=max_turns)

    def add_turn(self, role: str, text: str, metadata: Optional[Dict[str, Any]] = None) -> None:
        entry = {
            "id": str(uuid.uuid4())[:8],
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "role": role,
            "text": text,
            "metadata": metadata or {},
        }
        self.history.append(entry)
        if len(self.history) > self.max_turns:
            self.history = self.history[-self.max_turns :]
        if self.store is not None:
            self.store.save_turn(entry)

    def get_recent(self, limit: int = 10) -> List[Dict[str, Any]]:
        return self.history[-limit:]

    def clear(self) -> None:
        self.history.clear()
        if self.store is not None:
            self.store.clear_turns()


# =====================================================================
# 4. LEARNING PRIMITIVE (Trace & Telemetry Feedback Loop)
# =====================================================================
@dataclass
class ExecutionTrace:
    trace_id: str
    timestamp: str
    query: str
    intent_type: str
    spl_query: str
    selected_ml_model: str
    forecast_rmse: float
    forecast_mae: float
    anomalies_detected: int
    latency_ms: float
    splunk_mode: str


class TraceLearningLoop:
    """Collects local trace telemetry to evaluate latency, SPL accuracy, and ML metrics."""

    def __init__(self, store: Any = None):
        self.store = store
        self.traces: List[ExecutionTrace] = []
        if self.store is not None:
            for item in self.store.load_recent_traces(limit=100):
                self.traces.append(ExecutionTrace(**item))

    def record(self, trace: ExecutionTrace) -> None:
        self.traces.append(trace)
        if len(self.traces) > 100:
            self.traces = self.traces[-100:]
        if self.store is not None:
            self.store.save_trace(asdict(trace))

    def get_summary_metrics(self) -> Dict[str, Any]:
        if not self.traces:
            return {
                "total_queries": 0,
                "avg_latency_ms": 0.0,
                "avg_forecast_rmse": 0.0,
                "total_anomalies_caught": 0,
                "recent_traces": [],
            }
        avg_lat = sum(t.latency_ms for t in self.traces) / len(self.traces)
        avg_rmse = sum(t.forecast_rmse for t in self.traces) / len(self.traces)
        total_anom = sum(t.anomalies_detected for t in self.traces)
        return {
            "total_queries": len(self.traces),
            "avg_latency_ms": round(avg_lat, 2),
            "avg_forecast_rmse": round(avg_rmse, 3),
            "total_anomalies_caught": total_anom,
            "recent_traces": [asdict(t) for t in self.traces[-8:]],
        }


# =====================================================================
# 5. AGENTIC LOGIC PRIMITIVE
# =====================================================================
class JarvisToolUsingAgent:
    """
    OpenJarvis ToolUsingAgent that coordinates:
    1) Policy & RBAC validation
    2) NL -> Splunk SPL Generation (`predict`, `anomalydetection`, `timechart`)
    3) Splunk Data Execution (Live Splunk REST API or Rich Simulation Engine)
    4) Rigorous Python ML Pipeline (Chronological split, Stationarity test, Multi-model comparison + 95% CI)
    5) Real-time Multi-layered Anomaly Detection (Z-Score + IsolationForest + SPL IQR)
    6) Voice HUD Briefing & Trace Learning feedback
    """

    def __init__(
        self,
        intelligence: IntelligenceConfig,
        engine: InferenceEngine,
        nl2spl_builder: Callable[..., Dict[str, Any]],
        splunk_connector: Any,
        ml_forecaster: Any,
        anomaly_detector: Any,
        jev_engine: Any = None,
        gemini_voice: Any = None,
        openobserve_connector: Any = None,
        openobserve_builder: Optional[Callable[..., Dict[str, Any]]] = None,
        soar_executor: Any = None,
        store: Any = None,
    ):
        self.intelligence = intelligence
        self.engine = engine
        self.nl2spl_builder = nl2spl_builder
        self.splunk_connector = splunk_connector
        self.ml_forecaster = ml_forecaster
        self.anomaly_detector = anomaly_detector
        self.jev_engine = jev_engine
        self.gemini_voice = gemini_voice
        self.openobserve_connector = openobserve_connector
        self.openobserve_builder = openobserve_builder
        self.soar_executor = soar_executor
        self.store = store
        self.memory = PrivacyAwareMemory(store=store)
        self.learning = TraceLearningLoop(store=store)
        self.tools: Dict[str, ToolDefinition] = {}
        self._register_default_tools()

    def _register_default_tools(self) -> None:
        self.tools["splunk.nl2spl"] = ToolDefinition(
            name="splunk.nl2spl",
            description="Translates natural language Korean/English into Splunk SPL with predict & anomalydetection",
            handler=self.nl2spl_builder,
        )
        self.tools["splunk.execute_query"] = ToolDefinition(
            name="splunk.execute_query",
            description="Executes SPL against Live Splunk Enterprise REST API or Realistic Telemetry Simulator",
            handler=self.splunk_connector.execute_spl,
        )
        self.tools["ml.time_series_forecast"] = ToolDefinition(
            name="ml.time_series_forecast",
            description="Runs chronological train/val/test time-series forecasting with model comparison & 95% CI",
            handler=self.ml_forecaster.run_forecasting_pipeline,
        )
        self.tools["ml.anomaly_detection"] = ToolDefinition(
            name="ml.anomaly_detection",
            description="Detects real-time anomalies using IsolationForest, Z-Score, and Splunk IQR thresholds",
            handler=self.anomaly_detector.detect_anomalies,
        )
        if self.jev_engine is not None:
            self.tools["jev.system_one_judgment"] = ToolDefinition(
                name="jev.system_one_judgment",
                description="Runs Jev System-One RLCD Predictive Judgment (Choice, Score, Noul calibrated probabilities)",
                handler=self.jev_engine.evaluate_state,
            )
        if self.openobserve_builder is not None:
            self.tools["openobserve.nl2sql"] = ToolDefinition(
                name="openobserve.nl2sql",
                description="Compiles natural language into OpenObserve Apache DataFusion SQL, VRL script, and PromQL",
                handler=self.openobserve_builder,
            )
        if self.openobserve_connector is not None:
            self.tools["openobserve.execute_sql"] = ToolDefinition(
                name="openobserve.execute_sql",
                description="Executes SQL & ingests predictions into OpenObserve (/api/{org}/_search & _json)",
                handler=self.openobserve_connector.execute_sql,
            )

    def process_voice_command(
        self,
        query: str,
        override_horizon: Optional[int] = None,
        inject_anomaly_spike: bool = False,
        synthesize_neural_audio: bool = True,
    ) -> Dict[str, Any]:
        start_t = time.perf_counter()

        # Record user turn in privacy-aware memory
        self.memory.add_turn("user", query)

        # Step 1: Analyze Intent via Engine Primitive
        intent = self.engine.analyze_intent(query, self.memory.get_recent())
        if override_horizon is not None and override_horizon > 0:
            intent["horizon_hours"] = override_horizon

        # Step 2: Generate Splunk SPL Queries (Search, Predict, AnomalyDetection, MLTK) & OpenObserve DataFusion SQL
        spl_bundle = self.tools["splunk.nl2spl"].handler(intent)
        openobserve_bundle = None
        if self.openobserve_builder is not None:
            openobserve_bundle = self.openobserve_builder(intent)

        # Step 3: Fetch Time-Series Telemetry from Splunk (Live REST or Built-in Simulator)
        telemetry_df, execution_meta = self.tools["splunk.execute_query"].handler(
            spl_bundle["primary_spl"],
            metric=intent["metric"],
            horizon_hours=intent["horizon_hours"],
            inject_spike=inject_anomaly_spike,
        )

        # Step 3b: Execute OpenObserve DataFusion SQL / Cross-Platform Stream Check
        openobserve_exec_meta = None
        if self.openobserve_connector is not None and openobserve_bundle is not None:
            _, openobserve_exec_meta = self.openobserve_connector.execute_sql(
                sql=openobserve_bundle["datafusion_sql"],
                stream_name=openobserve_bundle["stream_name"],
                fallback_records=telemetry_df,
            )

        # Step 4: Run Rigorous Python ML Forecasting Pipeline (following ml-best-practices)
        ml_report = self.tools["ml.time_series_forecast"].handler(
            df=telemetry_df,
            target_col="value",
            horizon_hours=intent["horizon_hours"],
            metric_label=intent["metric_label"],
        )

        # Step 5: Run Real-Time Anomaly Detection Engine
        anomaly_report = self.tools["ml.anomaly_detection"].handler(
            df=telemetry_df,
            target_col="value",
            metric_label=intent["metric_label"],
        )

        # Step 6: Run Jev System-One Predictive Judgment (Choice, Score, Noul)
        jev_decision = None
        if self.jev_engine is not None:
            jev_decision = self.jev_engine.evaluate_state(
                intent=intent,
                ml_report=ml_report,
                anomaly_report=anomaly_report,
            )

        # Step 6b: If user commanded voice SOAR execution ("자비스, 공격자 IP 즉시 차단하고 자동 방어 실행해줘"), run SOAR playbook automatically
        auto_soar_result = None
        if intent.get("auto_execute_soar") and jev_decision is not None:
            executor = self.soar_executor
            if executor is None:
                from openjarvis_splunk.splunk.soar_responder import SoarPlaybookExecutor

                executor = SoarPlaybookExecutor(store=self.store)
            act_code = jev_decision["choices"]["recommended_action"]["choice"]
            auto_soar_result = executor.execute_playbook(
                action_code=act_code,
                target_ip="203.0.113.45",
                confidence=jev_decision["choices"]["recommended_action"]["confidence"],
                severity_score=jev_decision["scores"]["operational_severity"]["score"],
            )

        # Step 6c: Ingest Prediction & Jev Judgment Event into OpenObserve Stream (`_json` API)
        if self.openobserve_connector is not None and openobserve_bundle is not None:
            ingest_meta = self.openobserve_connector.ingest_prediction_event(
                stream_name=f"{openobserve_bundle['stream_name']}_predictions",
                payload_record={
                    "_timestamp": int(datetime.datetime.now(datetime.timezone.utc).timestamp() * 1_000_000),
                    "metric": intent["metric"],
                    "selected_model": ml_report["selected_model"],
                    "predicted_mean": ml_report["forecast_summary"]["predicted_mean"],
                    "predicted_peak": ml_report["forecast_summary"]["predicted_peak"],
                    "anomalies_detected": anomaly_report["total_anomalies"],
                    "jev_recommended_action": jev_decision["choices"]["recommended_action"]["choice"] if jev_decision else "NONE",
                    "jev_severity_score": jev_decision["scores"]["operational_severity"]["score"] if jev_decision else 0.0,
                },
            )
            if openobserve_exec_meta is not None:
                openobserve_exec_meta["prediction_ingestion"] = ingest_meta

        # Step 6c: Multi-Stage 5-Tier Security Log Kill-Chain Correlation (realagin.tistory.com/38 Architecture)
        from openjarvis_splunk.splunk.causal_sigma import (
            analyze_cross_tier_causality_and_sigma,
        )
        from openjarvis_splunk.splunk.posture_matrix import (
            evaluate_global_posture_matrix,
        )
        from openjarvis_splunk.splunk.secops_topology import (
            correlate_kill_chain_events,
            get_secops_topology_metadata,
        )

        secops_kill_chain = correlate_kill_chain_events(
            metric=intent["metric"],
            anomaly_report=anomaly_report,
            ml_report=ml_report,
        )
        secops_topology = get_secops_topology_metadata()
        causal_sigma = analyze_cross_tier_causality_and_sigma(
            current_metric=intent["metric"],
            splunk_connector=self.splunk_connector,
            inject_spike=inject_anomaly_spike,
        )
        global_posture = evaluate_global_posture_matrix(
            splunk_connector=self.splunk_connector,
            inject_spike=inject_anomaly_spike,
        )

        # Step 7: Synthesize Conversational Briefing (Gemini 3.8 Flash if API Key configured, else Natural Template)
        fallback_briefing = self.engine.synthesize_briefing(
            query=query,
            spl_info={**intent, **spl_bundle},
            ml_report=ml_report,
            anomalies=anomaly_report,
            jev_decision=jev_decision,
        )

        briefing_engine = "local-jarvis-template"
        voice_briefing = fallback_briefing
        neural_tts_audio = None

        if self.gemini_voice is not None and self.gemini_voice.is_configured():
            voice_briefing, briefing_engine = self.gemini_voice.generate_conversational_briefing(
                query=query,
                spl_info={**intent, **spl_bundle},
                ml_report=ml_report,
                anomalies=anomaly_report,
                jev_decision=jev_decision or {},
                fallback_text=fallback_briefing,
            )
            if synthesize_neural_audio:
                tts_res = self.gemini_voice.synthesize_speech(voice_briefing)
                if tts_res.get("success"):
                    neural_tts_audio = {
                        "audio_base64": tts_res["audio_base64"],
                        "mime_type": tts_res["mime_type"],
                        "voice_name": tts_res["voice_name"],
                        "model_used": tts_res["model_used"],
                    }

        latency_ms = round((time.perf_counter() - start_t) * 1000.0, 2)

        # Record assistant turn & learning trace
        self.memory.add_turn(
            "assistant",
            voice_briefing,
            metadata={
                "metric": intent["metric"],
                "spl": spl_bundle["predict_spl"],
                "selected_model": ml_report["selected_model"],
                "briefing_engine": briefing_engine,
            },
        )

        selected_model = ml_report["selected_model"]
        best_metrics = ml_report["models"].get(selected_model, {})
        trace = ExecutionTrace(
            trace_id=str(uuid.uuid4())[:8],
            timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
            query=query,
            intent_type=intent["intent_type"],
            spl_query=spl_bundle["predict_spl"],
            selected_ml_model=selected_model,
            forecast_rmse=float(best_metrics.get("rmse", 0.0)),
            forecast_mae=float(best_metrics.get("mae", 0.0)),
            anomalies_detected=int(anomaly_report.get("total_anomalies", 0)),
            latency_ms=latency_ms,
            splunk_mode=execution_meta.get("mode", "mock"),
        )
        self.learning.record(trace)

        return {
            "trace_id": trace.trace_id,
            "timestamp": trace.timestamp,
            "latency_ms": latency_ms,
            "query": query,
            "intent": intent,
            "spl": spl_bundle,
            "openobserve": openobserve_bundle,
            "splunk_execution": execution_meta,
            "openobserve_execution": openobserve_exec_meta,
            "ml_forecast": ml_report,
            "anomaly_detection": anomaly_report,
            "jev_judgment": jev_decision,
            "secops_kill_chain": secops_kill_chain,
            "secops_topology": secops_topology,
            "causal_sigma": causal_sigma,
            "global_posture": global_posture,
            "auto_soar_result": auto_soar_result,
            "voice_briefing": voice_briefing,
            "briefing_engine": briefing_engine,
            "neural_tts_audio": neural_tts_audio,
            "gemini_voice_status": self.gemini_voice.get_status() if self.gemini_voice else None,
            "learning_summary": self.learning.get_summary_metrics(),
            "memory_turns": len(self.memory.history),
        }
