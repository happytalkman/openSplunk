# OPEN.JARVIS × SPLUNK × OPENOBSERVE × JEV SYSTEM-ONE SENTINEL
**음성 대화 기반 온디바이스 5-Primitive 에이전트 · 5계층 통합 보안 관제(SecOps) · 시계열 ML 예측 · Jev 확률적 판단 및 자율 SOAR 방어 플랫폼**

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-00f0ff.svg)](#)
[![FastAPI](https://img.shields.io/badge/FastAPI-Cyber_HUD-00ff9d.svg)](#)
[![Splunk Enterprise](https://img.shields.io/badge/Splunk-SPL_%26_MLTK-ffb800.svg)](#)
[![OpenObserve](https://img.shields.io/badge/OpenObserve-DataFusion_SQL_%26_VRL-b866ff.svg)](#)
[![Gemini 3.x Neural Voice](https://img.shields.io/badge/Gemini_3.x-Neural_STT_%26_24kHz_TTS-0088ff.svg)](#)
[![Jev System-One](https://img.shields.io/badge/TypeSafe_Jev-RLCD_Choice_Score_Noul-ff3366.svg)](#)
[![Cloudflare Workers](https://img.shields.io/badge/Cloudflare_Edge-splunk.weaid.ai-f38020.svg)](https://splunk.weaid.ai)

> **라이브 글로벌 엣지 배포 URL**: **https://splunk.weaid.ai** (Cloudflare Workers + Durable Object SQLite `SentinelStateDO` + Hibernatable WebSocket `/ws/telemetry`)
> **상세 제품 요구사항 및 아키텍처 명세서**: [PRD.md](./PRD.md)

본 플랫폼은 GitHub의 주요 오픈소스 프로젝트와 엔터프라이즈 보안 관제 아키텍처를 하나로 통합한 **음성 대화형 자율 보안·인프라 예측 관제 시스템**입니다:
1. **`open-jarvis/OpenJarvis` (Stanford 온디바이스 AI 프레임워크)**: 5대 핵심 프리미티브(`Intelligence`, `Engine`, `Agentic Logic`, `Tools & Memory`, `Learning`) 및 `config/policy.yaml` 기반 RBAC 보안 정책
2. **`dmrr35/Open.Jarvis` (JARVIS 사이버 HUD 음성 데스크톱 어시스턴트)**: 실시간 어절 단위 음성 전사(Live Interim STT), 핸즈프리 `"자비스"` 웨이크워드 연속 청취, Gemini 3.1 Flash 24kHz 스튜디오 뉴럴 TTS(`Charon` 등), 로컬-클라우드 하이브리드 라우팅
3. **`openobserve/openobserve` (OpenObserve 오픈소스 클론 및 통합)**: `vendor/openobserve` 클론 내장, Apache DataFusion SQL, Window Anomaly SQL, VRL(Vector Remap Language) 인제스트 함수, PromQL 및 140x 압축 Parquet 스트림 API 연동
4. **TypeSafe AI `Jev` (System-One 예측 판단 모델)**: RLCD(Reinforcement Learning for Calibrated Decisions) 기반 타입화된 확률적 결정(`Choice` · `Score` · `Noul`) 및 반사실적(Counterfactual) What-If 방어 효과 시뮬레이션
5. **5계층 통합 보안 로그 시스템 (`https://realagin.tistory.com/38`)**: **pfSense 방화벽(UDP 514)** + **Suricata/Snort IPS** + **Security Onion Sguild IDS(`syslog-ng`)** + **Linux 감사 로그(`/var/log/auth.log` Universal Forwarder)** + **Nginx & ModSecurity WAF(`/var/log/nginx/access.log`)** 통합 수집·상관분석·자율 SOAR 방어

---

## 핵심 구현 기능 총람 (Complete Feature Matrix)

### 1. 자연스러운 실시간 음성 대화 (Gemini 3.x Neural Voice + Live Streaming STT) & 모바일 반응형 PWA 웹앱
* **모바일·태블릿 완벽 대응 반응형 웹앱 (PWA)**: 스마트폰·태블릿·데스크톱 해상도에 맞춰 8계층 헬스 매트릭스(`8열 → 4열 → 2열`), KPI 카드, 5계층 토폴로지 및 벤치마크 테이블 가로 터치 스크롤이 자동 최적화되며, 모바일 전용 **접이식 상단 상태 제어 바(`⚙️ 상태·제어`)**, **하단 5탭 빠른 섹션 네비게이션 바(`🎙️ 음성·명령` / `⚖️ Jev·SOAR` / `📈 예측차트` / `🛡️ 5계층보안` / `📥 인제스트`)**, **우측 하단 플로팅 음성 마이크 버튼(FAB)** 및 iOS/Android 홈 화면 추가(`/manifest.json`)를 지원합니다.
* **`.env` 기반 Gemini API 키 자동 로드 및 오류 시에만 키 입력 요청**: 로컬 `.env` 파일(`GEMINI_API_KEY`, Git 추적 제외)에서 API 키를 자동으로 읽어 즉시 동작하며, 키가 없거나 인증/쿼터 에러 발생 시에만 자동으로 키 입력창을 펼칩니다.
* **실시간 어절 단위 음성 전사 (`interimResults: true`)**: 중앙 **VOICE MIC** 버튼을 한 번 누르고 말하면 말하는 즉시 어절 단위로 입력창과 실시간 전사 프리뷰 박스에 글자가 타이핑되며, 말을 멈추면 두 번째 클릭 없이도 자동으로 분석과 브리핑을 실행합니다.
* **🗣️ 핸즈프리 `"자비스"` 연속 음성 호출 모드**: 상단 헤더의 **`[🗣️ 핸즈프리 "자비스" 호출]`**을 켜면 버튼 클릭 없이 연속 청취 루프를 유지합니다.
* **24kHz 스튜디오 뉴럴 보이스 (`gemini-3.1-flash-tts-preview`)**: `Charon`(중후한 JARVIS 보이스), `Kore`, `Fenrir`, `Aoede`, `Puck` 5종 스튜디오 보이스 및 Raw PCM → WAV 실시간 프레이밍을 지원합니다.
* **멀티 LLM 브리핑 엔진 실시간 전환**: 좌측 드롭다운에서 **① Gemini 3.8 Flash 하이브리드**, **② 로컬 Ollama (`llama3.1:8b`)**, **③ 온디바이스 결정론 엔진(0ms)**을 즉시 전환할 수 있습니다.
* **멀티턴(Multi-Turn) 음성 문맥 계승**: 앞선 질문의 분석 대상 지표와 인덱스를 기억하여 *"그럼 향후 48시간으로 늘려서 다시 예측해줘"*와 같은 후속 질문도 정확히 처리합니다.

### 2. 자연어 → Splunk SPL + OpenObserve DataFusion SQL/VRL + Sigma Rule 자동 컴파일러
한 번의 음성 명령으로 다음 **10종의 쿼리 및 인프라 설정**을 동시에 생성하고 RBAC 안전성을 검증합니다:
1. **Splunk Native `predict` (Kalman Filter `LLP5` / `LLT` / `LLB`)**:
   ```spl
   index="ids_sguild" sourcetype="securityonion:sguild" earliest=-7d@h latest=now
   | timechart span=1h count(eval(searchmatch("Alert Received") OR priority<=2)) as value
   | predict "value" as prediction algorithm=LLP5 future_timespan=24 holdback=0 period=24 upper95=upper95 lower95=lower95
   ```
2. **Splunk `anomalydetection` (`method=iqr action=annotate` + 이동 `Z-Score`)**
3. **Splunk MLTK (`| fit StateSpaceForecast "value" ...`)**
4. **5계층 킬체인(Kill-Chain) 통합 상관분석 SPL (`index IN ("fw_pfsense", "ips_suricata", "ids_sguild", "linux_audit", "web_nginx")`)**
5. **OpenObserve Apache DataFusion 시계열 집계 SQL (`SELECT histogram(_timestamp, '1 hour') AS zo_sql_key ...`)**
6. **OpenObserve DataFusion Window Anomaly SQL (`AVG(value) OVER (ORDER BY zo_sql_key ROWS BETWEEN 24 PRECEDING AND 1 PRECEDING)`)**
7. **OpenObserve VRL (Vector Remap Language) 스트림 인제스트 변환 스크립트**
8. **OpenObserve PromQL 메트릭 쿼리**
9. **범용 Sigma 통합 보안 탐지 룰 (YAML, MITRE ATT&CK 태그 포함)**
10. **실제 인프라 설정 파일 뷰어**: Splunk Universal Forwarder [`inputs.conf`](./config/splunk_infra/inputs.conf) 및 Security Onion Sguild IDS [`syslog-ng.conf`](./config/splunk_infra/syslog-ng.conf)

### 3. `realagin.tistory.com/38` 5계층 통합 보안 로그 파이프라인 & MITRE ATT&CK 킬체인
* **5계층 통합 로그 수집 토폴로지**:
  * **Tier 1 (`fw_pfsense`)**: pfSense 방화벽 원격 Syslog (`UDP 514`)
  * **Tier 2 (`ips_suricata`)**: pfSense Suricata/Snort IPS 인라인 Drop (`UDP 514`)
  * **Tier 3 (`ids_sguild`)**: Security Onion `/var/log/nsm/securityonion/sguild.log` → `syslog-ng` `"Alert Received"` 필터링 (`UDP 5140`)
  * **Tier 4 (`linux_audit`)**: Linux `/var/log/auth.log` SSH 인증 감사 → Splunk Universal Forwarder (`inputs.conf` → `TCP 9997`)
  * **Tier 5 (`web_nginx`)**: Nginx `/var/log/nginx/access.log` & ModSecurity WAF(`Rule 942100` SQLi) → Universal Forwarder (`TCP 9997`)
* **8계층 실시간 헬스 매트릭스 바 (`globalPostureBar`)**: 우측 최상단에서 5대 보안 계층 + 3대 코어 인프라(CPU, Memory, Web 5xx)의 현재 수치와 위험도를 실시간 감시하고 원클릭으로 전환합니다.
* **5단계 MITRE ATT&CK 킬체인 타임라인 & 🔗 5계층 리드-래그(Lead-Lag) 인과 상관 행렬**: 각 침투 단계의 MITRE 전술·기법(`T1046`, `T1190`, `T1059`, `T1110.001`, `T1505.003`)과 계층 간 선행 인과 동조화율(`%`)을 분석합니다.
* **🐉 Kali Linux 5계층 침투 공격 원클릭 시뮬레이터**: 클릭 한 번으로 5개 보안 계층 전체에 걸쳐 Kali 레드팀 침투 시나리오를 주입하고 실시간 탐지·예측을 검증합니다.

### 4. 온디바이스 시계열 머신러닝 예측 & STL 분해 파이프라인 (`ml-best-practices` 준수)
* **결측치(NULL) 빈도 감사 및 시계열 선형 보간 (`np.interp`)**
* **단위근 정상성(ADF $t$-통계량) 및 24시간 주기 계절성 자기상관 검정**
* **데이터 누수 방지를 위한 엄격한 시간순 분할 (`Train 70%` → `Validation 15%` → `Test 15%`) 및 `Train` 전용 `StandardScaler` 적합**
* **5종 예측 모델 경쟁 벤치마크 및 95% 부트스트랩 신뢰구간(CI)**:
  1. `Baseline_SeasonalNaive`
  2. `Splunk_Kalman_LLP5`
  3. `Ridge_Harmonic_Forecaster`
  4. `RandomForest_Lag_Forecaster`
  5. **`Jarvis_SuperEnsemble_Stack`** (역분산 가중 슈퍼 러너 스택 앙상블)
* **📊 STL 3성분 분해 (장기 추세 Trend · 24h 일주기 계절성 Seasonal · 불규칙 잔차 Residual) 차트 토글 & Durbin-Watson 잔차 자기상관 진단**
* **3중 합의(Consensus) 실시간 이상 징후 탐지**: 이동 윈도우 `Z-Score` + Splunk `IQR` 상·하한 + `IsolationForest` 비지도 이상치 점수 결합

### 5. Jev (TypeSafe AI) System-One 예측 판단 & 자율 SOAR 방어 · 롤백 엔진
* **Jev `Choice` · `Score` · `Noul` 보정 확률 판단 + 온라인 Brier 보정**: 최적 방어 조치 확률 분포(`Choice`), SLA 임계치 초과 및 자동 방어 트리거 이진 확률(`Noul`), `0.0 ~ 10.0` 위험도 루브릭 점수(`Score`)를 산출하며, HUD의 **`✔ 정탐(TP)` / `✖ 오탐(FP)`** 피드백으로 RLCD 로짓 보정을 실시간 학습합니다.
* **반사실적(Counterfactual) What-If 방어 효과 시뮬레이션**: SOAR 방어 조치 적용 전(초록색) vs 적용 후(보라색 점선) 예측 곡선을 차트에서 동시에 비교합니다.
* **⚡ 자율 SOAR 방어 플레이북 즉시 집행 & 원클릭 롤백 (`Undo`)**:
  * *"자비스, pfSense 방화벽 공격자 IP 즉시 차단하고 자동 방어 플레이북 실행해줘"*라고 말하거나 버튼을 클릭하면 `easyrule block wan`, `suricata drop`, `fail2ban-client set sshd banip`, `ModSecurity paranoia_level=3`, `kubectl scale` 명령을 즉시 집행하고, 필요 시 **`↩ 롤백(Undo)`** 버튼으로 즉시 원복합니다.
* **🛰️ 24/7 자율 센티넬 순찰 모드 (30초 주기)** 및 **📄 감사 보고서(`.md`) 원클릭 다운로드**

### 6. v3.0 엔터프라이즈 영속성 · 실시간 5계층 로그 인제스트 · WebSocket 스트리밍
* **SQLite WAL 영속 상태 저장소 (`openjarvis_splunk/core/storage.py`)**: 대화 이력, 학습 트레이스, SOAR 실행/롤백 이력, 실시간 수집 로그, Jev 피드백을 `data/openjarvis_sentinel.db`에 영구 저장합니다.
* **실시간 5계층 원시 로그 인제스트 게이트웨이 (`POST /api/ingest/logs`)**: pfSense, Suricata, Security Onion Sguild, Linux `auth.log`, Nginx/ModSecurity 원시 로그를 실시간 파싱하여 MITRE ATT&CK과 매핑합니다.
### 7. v4.0 "Apex Sentinel Edition" 업계 최고 수준 고도화
* **분포 무관(Distribution-Free) Split-Conformal 예측 구간 보정 (`P10` · `P50` · `P90` & `95% CI` + Winkler Score)**: Out-of-Sample 비순응 점수 분위수를 기반으로 유한 표본 커버리지를 보장하는 이중 팬 차트를 렌더링합니다.
* **양방향 Tabular CUSUM (Page-Hinkley) 구조적 레짐 변화점 탐지 & Spectral SNR (dB)**: 차트 모드 버튼으로 **① 예측+Conformal 구간**, **② STL 3성분 분해**, **③ CUSUM 레짐 변화점 드리프트**를 즉시 전환합니다.
* **Jev 의사결정 Shannon 엔트로피 & 재무 기대손실(Cost-Loss Utility Matrix)**: 미조치 기대 피해액(KRW) 대비 SOAR 방어 집행 시 **순 기대손실 절감액(Net EV Saved)**과 **RODA ROI(%)**를 실시간 산출합니다.
* **13-타겟 멀티 컴파일러 (Suricata IPS `.rules` + OASIS STIX 2.1 Threat Bundle JSON 포함)** 및 **`🛡️ STIX 2.1(.json)` 원클릭 다운로드**
* **와이어 호환 표준 인제스트 엔드포인트**: Splunk HEC (`POST /services/collector/event`), OpenObserve Bulk JSON (`POST /api/default/{stream}/_json`), STIX 2.1 Export (`GET /api/secops/stix`) 지원

### 8. v5.0 "Autonomous Cyber-Defense Singularity Edition" 고도화
* **Tukey HSD 통계적 동등성 티어링 (`Tier 1 (Top Equivalent)`, Studentized Range $q$-stat & Paired $p$-value)**: 5종 시계열 모델 간 오차 차이의 통계적 유의성을 검정하여 벤치마크 테이블에 표시합니다.
* **Exact Marginal Shapley (SHAP) 피처 기여도 워터폴 & 4모드 차트**: 차트 모드 버튼으로 **① 예측+Conformal 구간**, **② STL 3성분 분해**, **③ CUSUM 레짐 변화점**, **④ Shapley(SHAP) 피처 기여도 바 차트**를 즉시 전환합니다.
* **Jev 다목적 파레토 프론티어 (`pareto_frontier`) & UEBA 엔티티 행동 위험 스코어링 (`ueba_entity_risk`)**: 공격자 IP, 타겟 DMZ 자산, 특권 계정(`root/admin`)의 다계층 행동 위험 점수(`0~100`)를 실시간 산출합니다.
* **15-타겟 멀티 컴파일러 (Google Chronicle YARA-L 2.0 & OpenTelemetry Collector YAML 추가)** 및 **OpenTelemetry OTLP/HTTP (`POST /v1/logs`) + Prometheus OpenMetrics (`GET /metrics`)** 엔드포인트 지원

### 9. v6.0 "Omni-SIEM & Probabilistic Bandit Sovereign Edition" 고도화
* **Population Stability Index (PSI), 1D Wasserstein 분포 드리프트 & Proper Scoring CRPS (`drift_and_proper_scoring`)**: 시계열 학습-평가 구간 간 분포 이동(Covariate Shift)과 연속 순위 확률 점수(CRPS)를 실시간 진단합니다.
* **Beta-Bernoulli Thompson Sampling + UCB95 컨텍스추얼 밴딧 & ECE (`contextual_bandit`)**: 분석가 피드백과 Jev 확률을 결합한 베이지안 사후 분포($\alpha, \beta$) 및 UCB95 탐색 상한, 기대 보정 오차(ECE)를 산출합니다.
* **18-타겟 Omni-SIEM / eBPF / IaC 멀티 컴파일러**: **Microsoft Sentinel KQL**, **CNCF Falco eBPF 커널 런타임 룰**, **Terraform Cloudflare WAF 자동 격리 코드(`.tf`)** 를 추가하여 총 18종 타겟을 동시 생성하며, **`GET /api/openapi.json`** (OpenAPI 3.1.0) 명세를 제공합니다.

### 10. v7.0 "Quantum-Fractal & eBPF Zero-Trust Apex Edition" 고도화
* **Rescaled-Range (R/S) Hurst 지수($H$) & Sample Entropy 프랙탈 복잡도 (`fractal_dynamics`)**: 시계열의 장기 기억 레짐 판별과 본질적 예측 가능성(`%`)을 실시간 산출합니다.
* **극단값 이론(EVT Generalized Pareto) 99% Tail-Risk ($\text{VaR}_{99}$ / $\text{CVaR}_{99}$) & Kelly 최적 리소스 배분 (`tail_risk_evt`)** + **5모드 차트 (`⚖️ Jev 파레토 프론티어 & Bandit UCB95 보기` 추가)**
* **21-타겟 Omni-Compiler**: **Linux Kernel XDP/eBPF Wire-Speed 패킷 드롭 C 코드(`XDP_DROP`)**, **Elastic Security EQL 시퀀스 룰**, **Kubernetes Calico Zero-Trust `GlobalNetworkPolicy`** 를 추가하여 총 21종 타겟을 동시 컴파일하며, **NIST CSF 2.0 / ISO 27001 / PCI-DSS v4.0 / KISA ISMS-P** 규제 준수 매트릭스를 자동 매핑합니다.

### 11. v8.0 "Nash Game-Theoretic & 24-Target Autonomous Cyber-Sovereign Edition" 고도화
* **Discrete Fourier (FFT) 스펙트럼 피리오도그램 (`periodogram_bins`) & 6-모드 차트**: 8개 조화 주기(`168h~4h`)의 주파수 파워 밀도를 분석하고 6번째 차트 뷰(**`📡 FFT 스펙트럼 피리오도그램 보기`**)로 시각화합니다.
* **Stackelberg / Nash 제로섬 미니맥스 사이버 방어 게임 균형 (`game_theoretic_equilibrium`)**: 공격자-방어자 혼합 전략 내시 균형 생존율(`minimax_defense_survival_pct`)과 후회 경계(`nash_regret_bound`)를 실시간 산출합니다.
* **MITRE D3FEND 방어 온톨로지 (`D3-NTA, D3-ITF, D3-PSA, D3-AL, D3-ALF`) & 24-타겟 Omni-Compiler**: **OCSF v1.1.0 Detection Finding (JSON)**, **Ansible SOAR 자동 격리 플레이북 (YAML)**, **AWS Cedar Zero-Trust Policy-as-Code**를 추가하여 총 **24종** 타겟을 단일 음성 명령으로 동시 컴파일합니다.

### 12. v9.0 "Wavelet-Chaos & 27-Target Autonomous Cyber-Hyperion Edition" 고도화
* **3-Level Dyadic Haar 이산 웨이블릿 변환(DWT) & Rosenstein 최대 랴푸노프 지수($\lambda_{\max}$) (`wavelet_and_chaos`)**: 7-모드 인터랙티브 차트(**`🌀 Haar 웨이블릿(DWT) 다중해상도 에너지 보기`** 추가)로 스케일별(`2h, 4h, 8h`) 에너지 비중과 카오스 안정성을 분석합니다.
* **은닉 마르코프 킬체인(HMM Viterbi 사후 분포 `markov_kill_chain`)**: 공격자의 차기 MITRE 전술 전이 확률을 예측하여 Jev 패널에 실시간 표시합니다.
* **27-타겟 Omni-Compiler & 전수 벤치마크 엔드포인트 (`GET /api/benchmark`)**: **Cilium Tetragon eBPF Kprobe `TracingPolicy` (`Sigkill`)**, **AWS WAFv2 Rule (JSON)**, **Zeek NSM Autonomous NetControl (`.zeek`)** 을 추가하여 총 **27종** 타겟을 동시 컴파일합니다.

### 13. v10.0 "Omni-Sovereign 30-Target & Causal-POMDP Singularity Edition" 고도화
* **5계층 Granger 인과성 F-검정 (`granger_f_stat`) & 방향성 전달 엔트로피 (`transfer_entropy_bits`)**: 5대 보안 계층 간 정보 흐름(bits)과 인과적 선행성을 엄밀히 정량화합니다.
* **3-Step 할인 POMDP 벨만 가치 반복 (`pomdp_planner`, $Q^*(b,a)$) & 8-모드 차트**: 8번째 차트 뷰(**`🔮 HMM 전술 전이 확률 & POMDP 벨만 가치 보기`**)와 상단 **`🏆 7대 지표 전수 벤치마크`** 원클릭 버튼을 제공합니다.
* **30-타겟 Omni-Compiler & 심층 헬스 프로브 (`GET /api/healthz/deep`)**: **CrowdStrike Falcon LogScale FQL**, **CNCF OPA Rego Gatekeeper Policy**, **Istio Service Mesh L7 `AuthorizationPolicy`** 를 추가하여 총 **30종** 타겟을 단일 음성 명령으로 동시 생성합니다.

---

## 프로젝트 디렉터리 구조 (Directory Structure)

```text
c:\opensplunk\
├── main.py                                    # 통합 실행 엔트리포인트 (웹 HUD 서버 / --demo 벤치마크 / --cli 콘솔)
├── PRD.md                                     # 상세 제품 요구사항 및 아키텍처 명세서 (PRD v3.0)
├── README.md                                  # 프로젝트 가이드 및 전체 기능 문서
├── pyproject.toml                             # Python 패키지 및 의존성 정의
├── requirements.txt                           # 고정 의존성 목록
├── docker-compose.yml                         # Splunk Enterprise + OpenObserve + Ollama 통합 컨테이너 스택
├── .env.example                               # 환경 변수 템플릿 (기본 Gemini API 키 포함)
├── config/
│   ├── policy.yaml                            # OpenJarvis 5-Primitive RBAC 보안 정책 및 폴백 설정
│   └── splunk_infra/
│       ├── inputs.conf                        # Splunk Universal Forwarder (/var/log/auth.log, nginx) & Indexer (:9997, UDP 514) 설정
│       └── syslog-ng.conf                     # Security Onion Sguild IDS (/var/log/nsm/securityonion/sguild.log) 실시간 포워딩 설정
├── openjarvis_splunk/
│   ├── __init__.py
│   ├── server.py                              # FastAPI 백엔드 데몬, WebSocket 텔레메트리 버스 & v3.0 REST API 라우터
│   ├── core/
│   │   ├── primitives.py                      # Stanford OpenJarvis 5대 핵심 프리미티브 및 멀티턴 에이전트 로직
│   │   ├── gemini_voice.py                    # Gemini 3.x Neural STT, Conversational LLM (Ollama 폴백), 24kHz Studio TTS
│   │   └── storage.py                         # SQLite WAL 영속 상태 저장소 (대화·트레이스·SOAR·원시로그·RLCD 피드백)
│   ├── splunk/
│   │   ├── nl2spl.py                          # 자연어 -> Splunk SPL (predict, anomalydetection, MLTK) 컴파일러 & RBAC 검증
│   │   ├── connector.py                       # 듀얼 모드 Splunk Enterprise REST/HEC 커넥터 & 168시간 시계열 시뮬레이터
│   │   ├── log_ingestor.py                    # 실시간 5계층 원시 보안 로그 파서 & MITRE ATT&CK 정규화 게이트웨이
│   │   ├── secops_topology.py                 # realagin.tistory.com/38 5계층 보안 토폴로지 & MITRE ATT&CK 킬체인 상관분석기
│   │   ├── soar_responder.py                  # 자율 SOAR 방어 플레이북 실행/롤백기 & Kali Linux 5계층 침투 공격 시뮬레이터
│   │   ├── causal_sigma.py                    # 5계층 리드-래그 인과 상관 행렬 분석기 & 범용 Sigma 탐지 룰(YAML) 생성기
│   │   └── posture_matrix.py                  # 8계층 실시간 보안·인프라 통합 헬스 매트릭스 평가기
│   ├── openobserve/
│   │   ├── __init__.py
│   │   └── connector.py                       # OpenObserve Apache DataFusion SQL, Window Anomaly SQL, VRL, PromQL & REST API 연동
│   ├── ml/
│   │   ├── forecaster.py                      # 5종 시계열 예측 모델(SuperEnsemble 포함), STL 분해, Durbin-Watson, 3중 이상 탐지
│   │   └── jev_judgment.py                    # Jev (TypeSafe AI) System-One 예측 판단 (Choice, Score, Noul, 온라인 Brier 보정)
│   └── static/
│       └── index.html                         # JARVIS 사이버 HUD 웹 대시보드 (WebSocket, Live STT/TTS, 원시 로그 인제스트, SOAR 롤백)
├── tests/
│   └── test_platform.py                       # 전체 아키텍처 단위 및 통합 테스트 스위트 (v3.0 검증 포함)
└── vendor/
    └── openobserve/                           # 클론된 OpenObserve (openobserve/openobserve) 오픈소스 저장소
```

---

## 빠른 시작 및 실행 가이드 (Quick Start)

### 1. JARVIS 사이버 HUD 웹 서버 실행
```powershell
.\.venv\Scripts\python.exe main.py
```
브라우저에서 **`http://127.0.0.1:8090`** 에 접속합니다.
* **음성 명령**: 중앙 **VOICE MIC** 버튼을 한 번 누르고 말씀하시면 실시간 어절 단위 전사 후 분석과 JARVIS 음성 브리핑이 자동 실행됩니다.
* **Kali 5계층 공격 & SOAR 자동 방어/롤백 실습**: 우측 4번 패널의 **`[🐉 Kali 5계층 침투 공격 시뮬레이션]`** 클릭 후 1번 Jev 패널의 **`[⚡ Jev 권고 자동 방어(SOAR) 즉시 실행]`** 또는 7B 패널의 **`[↩ 롤백(Undo)]`**을 클릭합니다.
* **실시간 원시 로그 인제스트**: 7A 패널에서 샘플 로그 버튼을 클릭하고 **`[📥 실시간 로그 인제스트]`**를 눌러 SQLite WAL 저장과 WebSocket 실시간 피드를 확인합니다.

### 2. 멀티 시나리오 벤치마크 데모 및 통합 테스트 실행
```powershell
# 3대 핵심 시나리오 터미널 벤치마크 실행
.\.venv\Scripts\python.exe main.py --demo

# 전체 통합 테스트 스위트 실행
.\.venv\Scripts\python.exe -c "import tests.test_platform as t; t.test_nl2spl_and_rbac_safety(); t.test_ml_forecasting_best_practices(); t.test_realtime_anomaly_detection_and_voice_briefing(); t.test_v3_persistence_ingestor_soar_rollback_and_jev_feedback(); print('ALL_V3_ENTERPRISE_TESTS_PASSED')"
```

### 3. (선택) Docker Compose로 실제 Splunk Enterprise + OpenObserve + Ollama 동시 기동
```powershell
docker compose up -d
```
* **Splunk Enterprise Web UI**: `http://localhost:8000` (`admin` / `OpenJarvis2026!`)
* **OpenObserve Web UI & DataFusion API**: `http://localhost:5080` (`root@openjarvis.ai` / `OpenJarvis2026!`)
* **Ollama Local LLM API**: `http://localhost:11434`
