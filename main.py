"""
Standalone CLI & Interactive Voice/Text Runner for OpenJarvis + Splunk.
Usage:
  python main.py                  # Starts the Cyber-HUD Web Server on http://127.0.0.1:8090
  python main.py --cli            # Interactive terminal JARVIS voice/text console
  python main.py --demo           # Runs an automated multi-scenario benchmark & prints full report
"""

from __future__ import annotations

import argparse
import os
import sys

import uvicorn
from dotenv import load_dotenv

from openjarvis_splunk.server import app, jarvis_agent


def run_demo_scenarios() -> None:
    print("=" * 88)
    print(" [OPEN.JARVIS x SPLUNK] 5-Primitive On-Device Voice Analytics & Predictive Benchmark")
    print("=" * 88)

    scenarios = [
        ("자비스, 메인 서버 CPU 사용률 추이를 분석하고 향후 24시간 부하 예측과 이상 징후를 브리핑해줘", 24, False),
        ("자비스, 웹 서비스 500 에러 발생 건수를 Splunk에서 조회하고 48시간 장애 예측 모델 비교해줘", 48, True),
        ("자비스, 보안 인덱스 로그인 실패 및 침입 위협 점수를 분석하고 향후 24시간 공격 추이 예측해줘", 24, False),
    ]

    for idx, (query, horizon, spike) in enumerate(scenarios, start=1):
        print(f"\n[Scenario {idx}] 음성 명령: \"{query}\" (Horizon={horizon}h, Spike={spike})")
        res = jarvis_agent.process_voice_command(
            query=query,
            override_horizon=horizon,
            inject_anomaly_spike=spike,
        )
        spl = res["spl"]
        ml = res["ml_forecast"]
        anom = res["anomaly_detection"]
        best_model = ml["selected_model"]
        best_m = ml["models"][best_model]

        print(f"  ├─ [1. NL -> SPL predict] {spl['predict_spl']}")
        print(f"  ├─ [2. NL -> SPL anomaly] {spl['anomaly_spl']}")
        print(
            f"  ├─ [3. ML Chronological Split] Train={ml['chronological_split']['train_samples']}h | "
            f"Val={ml['chronological_split']['validation_samples']}h | Test={ml['chronological_split']['test_samples']}h "
            f"(Null Imputed={ml['missing_value_audit']['null_count']})"
        )
        print(
            f"  ├─ [4. Selected Model] ★ {best_model} | RMSE={best_m['rmse']} (95% CI: {best_m['rmse_95_ci']}) | "
            f"MAE={best_m['mae']} | R²={best_m['r2_score']}"
        )
        print(
            f"  ├─ [5. Real-Time Anomaly] 감지={anom['total_anomalies']}건 (CRITICAL={anom['critical_count']}건) | "
            f"Risk={anom['risk_level']}"
        )
        print(f"  └─ [6. JARVIS 음성 브리핑] {res['voice_briefing']}")

    print("\n" + "=" * 88)
    summary = jarvis_agent.learning.get_summary_metrics()
    print(
        f" [OpenJarvis Learning Trace Summary] Total Queries={summary['total_queries']} | "
        f"Avg Latency={summary['avg_latency_ms']}ms | Avg RMSE={summary['avg_forecast_rmse']}"
    )
    print("=" * 88)


def run_interactive_cli() -> None:
    print("=" * 75)
    print(" OPEN.JARVIS x SPLUNK 대화형 콘솔 (종료하려면 'exit' 또는 'quit' 입력)")
    print("=" * 75)
    while True:
        try:
            q = input("\n🎙️ [보스 명령] > ").strip()
        except (EOFError, KeyboardInterrupt):
            break
        if not q or q.lower() in ("exit", "quit", "종료"):
            break
        res = jarvis_agent.process_voice_command(q)
        print(f"\n[SPL predict] {res['spl']['predict_spl']}")
        print(f"[최적 예측 모델] {res['ml_forecast']['selected_model']} (RMSE: {res['ml_forecast']['models'][res['ml_forecast']['selected_model']]['rmse']})")
        print(f"\n🔊 [JARVIS 브리핑]:\n{res['voice_briefing']}\n")


def main() -> None:
    load_dotenv()
    parser = argparse.ArgumentParser(description="OpenJarvis + Splunk Unified Platform")
    parser.add_argument("--demo", action="store_true", help="Run automated multi-scenario benchmark")
    parser.add_argument("--cli", action="store_true", help="Run interactive CLI voice/text session")
    parser.add_argument("--host", default=os.getenv("HOST", "127.0.0.1"), help="Bind host")
    parser.add_argument("--port", type=int, default=int(os.getenv("PORT", "8090")), help="Bind port")
    args = parser.parse_args()

    if args.demo:
        run_demo_scenarios()
    elif args.cli:
        run_interactive_cli()
    else:
        print(f"Starting OpenJarvis x Splunk Cyber-HUD Server on http://{args.host}:{args.port}")
        uvicorn.run(app, host=args.host, port=args.port)


if __name__ == "__main__":
    main()
