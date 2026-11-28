# Product Requirements Document (PRD)
## 프로젝트명: OPEN.JARVIS × SPLUNK × OPENOBSERVE × JEV SYSTEM-ONE SENTINEL
**음성 대화 기반 온디바이스 5-Primitive 에이전트 · 5계층 통합 보안 관제(SecOps) · 시계열 ML 예측 · Jev 확률적 판단 및 자율 SOAR 방어 플랫폼**

- **문서 버전**: v10.0.0 ("Omni-Sovereign 30-Target & Causal-POMDP Singularity Edition" — On-Device FastAPI & Cloudflare Edge Dual Runtime)
- **작성일**: 2026-11-28
- **라이브 프로덕션 도메인**: **https://splunk.weaid.ai** (`openjarvis-splunk-sentinel` Cloudflare Worker + SQLite Durable Object `SentinelStateDO` + `weaid.ai` Custom Domain DNS)
- **참조 아키텍처**:
  1. **Stanford `open-jarvis/OpenJarvis`**: 5-Primitive 온디바이스 에이전트 아키텍처 (`Intelligence`, `Engine`, `Agentic Logic`, `Tools & Memory`, `Learning`)
  2. **`dmrr35/Open.Jarvis`**: Windows/데스크톱 JARVIS 사이버 HUD, 듀얼 채널 음성(STT/TTS) + 텍스트 라우팅 및 로컬-클라우드 하이브리드 폴백
  3. **TypeSafe AI `Jev` (System-One Decision Model)**: RLCD(Reinforcement Learning for Calibrated Decisions) 기반 타입화된 확률적 판단 프리미티브 (`Choice`, `Score`, `Noul`)
  4. **OpenObserve (`openobserve/openobserve`)**: Apache DataFusion SQL, VRL(Vector Remap Language), PromQL 및 140x 압축 Parquet 스트림 엔진
  5. **5계층 통합 보안 로그 시스템 (`https://realagin.tistory.com/38`)**: pfSense 방화벽(UDP 514), Suricata/Snort IPS, Security Onion Sguild IDS(`syslog-ng`), Linux 감사 로그(`/var/log/auth.log` Universal Forwarder), Nginx & ModSecurity WAF(`/var/log/nginx/access.log`)

---

## 1. 제품 개요 및 비전 (Executive Summary)

기존 보안 관제(SIEM/SOAR) 및 IT 인프라 모니터링 환경에서는 분석가가 복잡한 **Splunk SPL**이나 **OpenObserve DataFusion SQL** 문법을 직접 작성하고, 여러 대시보드를 오가며 이상 징후를 수동으로 상관분석해야 했습니다. 또한 일반적인 생성형 LLM(Autoregressive LLM)만으로는 정교한 시계열 수치 예측이나 수학적으로 보정된(Calibrated) 의사결정 확률을 산출하기 어렵다는 한계가 있었습니다.

**OPEN.JARVIS × SPLUNK × OPENOBSERVE × JEV SENTINEL**은 이러한 문제를 해결하기 위해 설계된 **음성 대화 기반 자율 보안·인프라 예측 관제 플랫폼**입니다. 사용자는 마이크를 통해 한국어 또는 영어로 자연스럽게 질문하거나 명령("자비스, Security Onion Sguild IDS 침입 탐지 로그를 조회하고 향후 24시간 공격 급증 예측과 자동 방어 플레이북을 실행해줘")을 내리기만 하면 다음의 전 과정이 단일 파이프라인으로 자동 수행됩니다:

1. **실시간 어절 단위 음성 전사(Live Interim STT) 및 핸즈프리 웨이크워드("자비스") 연속 호출**
2. **자연어 → Splunk SPL(4종) + OpenObserve DataFusion SQL/VRL/PromQL(4종) + Sigma 탐지 룰(YAML) 동시 자동 컴파일 및 RBAC 보안 검증**
3. **5계층 통합 보안 로그(pfSense · IPS · Sguild IDS · Linux `auth.log` · Nginx WAF) 킬체인 상관분석 및 MITRE ATT&CK 전술·기법 자동 매핑**
4. **엄격한 머신러닝 모범 사례(ML Best Practices)를 준수한 5종 시계열 예측 모델 벤치마크(`Jarvis_SuperEnsemble_Stack` 포함), STL 3성분 분해, 95% 신뢰구간 산출**
5. **3중 합의(Z-Score + Splunk IQR + IsolationForest) 실시간 이상 징후 탐지 및 5계층 리드-래그(Lead-Lag) 인과 상관도 분석**
6. **Jev (TypeSafe AI) System-One 예측 판단(`Choice` · `Score` · `Noul`) 및 반사실적(Counterfactual) What-If 방어 효과 시뮬레이션**
7. **자율 SOAR 방어 플레이북 즉시 집행(`easyrule block`, `suricata drop`, `fail2ban`, `kubectl scale`) 및 Gemini 3.x 스튜디오 뉴럴 보이스(`Charon` 등) 구어체 음성 브리핑**
8. **모바일·태블릿 반응형 웹앱 (Responsive PWA)**: 모바일 접이식 상태 헤더, 하단 5탭 퀵 네비게이션 바, 플로팅 마이크 FAB, iOS Safari 자동 줌 방지(`16px` 입력 폼), 가로 터치 스크롤 SPL/SQL 탭 리본 및 `/manifest.json` 홈 화면 웹앱 설치 지원

---

## 2. 전체 시스템 아키텍처 (System Architecture)

```mermaid
flowchart TD
    subgraph UserLayer["1. 사용자 음성 대화 및 사이버 HUD 계층 (dmrr35/Open.Jarvis 스타일)"]
        MIC["🎙️ 실시간 음성 입력\n(Live Streaming Interim STT +\n핸즈프리 '자비스' 웨이크워드)"]
        HUD["🖥️ JARVIS Cyber-HUD 대시보드\n(8계층 헬스 매트릭스 / 예측 차트 / STL 분해 /\nJev 확률 패널 / 킬체인 타임라인)"]
        TTS["🔊 Gemini 3.1 Flash Neural TTS\n(24kHz 스튜디오 보이스: Charon/Kore/Fenrir/Aoede/Puck)"]
    end

    subgraph JarvisCore["2. Stanford OpenJarvis 5-Primitive 에이전트 코어"]
        P1["Primitive 1: Intelligence\n(모델 레지스트리 & 폴백 체인)"]
        P2["Primitive 2: Engine\n(Gemini 3.8 Flash ↔ Ollama llama3.1:8b ↔ Local Hybrid)"]
        P3["Primitive 3: Agentic Logic\n(JarvisToolUsingAgent 오케스트레이터)"]
        P4["Primitive 4: Tools & Privacy Memory\n(멀티턴 대화 문맥 계승 & RBAC Policy 검증)"]
        P5["Primitive 5: Trace Learning Loop\n(Latency, RMSE, MAE, Anomaly 피드백 기록)"]
    end

    subgraph SecOpsData["3. 듀얼 옵저버빌리티 및 5계층 통합 보안 로그 파이프라인 (realagin.tistory.com/38)"]
        SPL["Splunk Enterprise / Simulator\n(predict LLP5, anomalydetection, MLTK)"]
        OO["OpenObserve (vendor/openobserve)\n(Apache DataFusion SQL, VRL, PromQL, 140x Parquet)"]
        TIERS["5-Tier SecOps Log Sources\n1. pfSense FW (UDP 514 -> fw_pfsense)\n2. Suricata IPS (UDP 514 -> ips_suricata)\n3. Security Onion Sguild IDS (syslog-ng -> ids_sguild)\n4. Linux /var/log/auth.log (UF :9997 -> linux_audit)\n5. Nginx & ModSecurity WAF (UF :9997 -> web_nginx)"]
    end

    subgraph MLPrediction["4. 3-Tier 정량 예측 · 확률 판단 · 자율 방어 계층"]
        ML["Tier 1: 온디바이스 시계열 ML 엔진\n(결측치 보간 -> ADF/24h 계절성 검정 ->\n70/15/15 시간순 분할 -> 5종 모델 경쟁 &\nJarvis_SuperEnsemble_Stack + STL 분해)"]
        ANOM["3중 합의 이상 탐지 & 인과 분석\n(Rolling Z-Score + Splunk IQR + IsolationForest\n+ 5계층 Lead-Lag 인과 상관 행렬)"]
        JEV["Tier 2: Jev (TypeSafe AI) System-One 판단\n(RLCD 보정 확률: Choice · Score · Noul\n+ Counterfactual What-If 완화 시뮬레이션)"]
        SOAR["Tier 3: 자율 SOAR 방어 플레이북 실행기\n(pfSense EasyRule 차단 / Suricata Drop /\nFail2Ban SSH 격리 / ModSecurity 격상 / K8s 스케일링)"]
    end

    MIC --> P3
    P1 & P2 & P4 & P5 <--> P3
    P3 --> SPL & OO
    TIERS --> SPL & OO
    SPL & OO --> ML & ANOM
    ML & ANOM --> JEV
    JEV --> SOAR
    JEV & ML & SOAR --> P2
    P2 --> TTS & HUD
```

---

## 3. 상세 기능 요구사항 및 구현 명세 (Functional Specifications)

### 3.1. Stanford OpenJarvis 5-Primitive 에이전트 코어 (`openjarvis_splunk/core/primitives.py`)
1. **Primitive 1 — `IntelligenceConfig`**:
   * `config/policy.yaml`을 로드하여 기본 모델(`jarvis-splunk-hybrid-v1`), 컨텍스트 윈도우(`32,768`), 프라이버시 모드(`local_first`), 폴백 체인(`Gemini 3.8 Flash` → `Ollama llama3.1:8b` → `Local Deterministic Engine`)을 관리합니다.
2. **Primitive 2 — `InferenceEngine` (`HybridJarvisEngine`)**:
   * 사용자의 자연어 명령에서 분석 대상 지표(`metric`), 인덱스(`index`), 소스 타입(`sourcetype`), 예측 시간 범위(`12h`, `24h`, `48h`, `72h`), SPL 예측 알고리즘(`LLP5`, `LLT`, `LLB`), 그리고 **음성 SOAR 즉시 집행 의도(`auto_execute_soar`)**를 정확히 분류합니다.
   * **멀티턴(Multi-Turn) 문맥 자동 계승**: 사용자가 앞선 턴에서 *"Security Onion Sguild IDS 로그 분석해줘"*라고 한 뒤 다음 턴에 지표 언급 없이 *"그럼 향후 48시간으로 늘려서 다시 예측해줘"*라고 말하면 직전 턴의 `ids_sguild_alerts` 지표를 자동으로 이어받아 분석합니다.
3. **Primitive 3 — `JarvisToolUsingAgent`**:
   * 등록된 도구 카탈로그(`splunk.nl2spl`, `splunk.execute_query`, `openobserve.nl2sql`, `openobserve.execute_sql`, `ml.time_series_forecast`, `ml.anomaly_detection`, `jev.system_one_judgment`)를 순차·병렬 오케스트레이션합니다.
4. **Primitive 4 — `PrivacyAwareMemory` & RBAC Policy**:
   * 최근 30턴의 사용자-자비스 대화 이력과 메타데이터를 로컬 메모리에 보존하고 HUD 좌측 하단 타임라인에 실시간 렌더링합니다.
   * `delete`, `outputlookup`, `collect`, `script`, `sendemail` (SPL) 및 `DROP`, `DELETE`, `TRUNCATE`, `ALTER` (DataFusion SQL) 등 파괴적 쿼리를 사전 차단합니다.
5. **Primitive 5 — `TraceLearningLoop`**:
   * 매 실행마다 `trace_id`, 실행 지연 시간(`latency_ms`), 채택된 최적 ML 모델, `forecast_rmse`, `forecast_mae`, 탐지된 이상 징후 건수를 기록하고 누적 평균 지표를 HUD에 피드백합니다.

---

### 3.2. 자연어 음성 대화 파이프라인 (`openjarvis_splunk/core/gemini_voice.py`)
1. **`.env` 기반 Gemini API 키 자동 로드 및 스마트 폴백 정책**:
   * 로컬 `.env` 파일(`.gitignore` 보호 대상)의 `GEMINI_API_KEY` 또는 환경변수를 자동 로드하여 초기 설정 없이 즉시 활성화됩니다.
   * 평소에는 키 입력창을 숨겨 깔끔한 HUD를 유지하며, 인증 만료나 쿼터 초과(`HTTP 400/401/403/429`)가 실제로 발생했을 때만 입력창을 자동으로 펼쳐 사용자에게 새 키를 요청합니다.
2. **실시간 어절 단위 스트리밍 음성 전사 (Live Interim STT) + 핸즈프리 웨이크워드**:
   * 마이크 버튼 클릭 즉시 기존 입력창 텍스트를 비우고, `SpeechRecognition`의 `interimResults = true` 스트리밍 모드를 통해 **사용자가 말하는 매 순간 어절 단위로 입력창과 프리뷰 박스에 실시간 타이핑**합니다.
   * 발화가 멈추면 두 번째 클릭 없이도 자동으로 발화 종료를 감지하여 분석을 즉시 실행합니다.
   * **`🗣️ 핸즈프리 "자비스" 호출` 모드**: 상단 헤더 체크박스 활성화 시 마이크가 연속 청취 루프를 유지하여 버튼 클릭 없이 언제든 음성 명령을 내릴 수 있습니다.
   * 브라우저 Web Speech 미지원 환경에서는 `MediaRecorder` + 자동 침묵 타이머(4.8초)를 통해 `gemini-3.5-transcribe` 멀티모달 오디오 전사로 자동 폴백합니다.
3. **멀티 LLM 구어체 브리핑 생성 (`gemini-3.8-flash` / `Ollama` / `Local`)**:
   * 기계적인 변수명(`Ridge_Harmonic_Forecaster` 등)을 그대로 읽지 않고 *"푸리에 조화 회귀 예측 모델"*, *"자비스 슈퍼 앙상블 스택 모델"* 등 자연스러운 한국어 비서 화법으로 변환하여 브리핑합니다.
   * 좌측 드롭다운에서 언제든 **① Gemini 3.8 Flash 하이브리드**, **② 로컬 Ollama (`llama3.1:8b`)**, **③ 온디바이스 초고속 결정론 엔진(0ms)** 중 선택할 수 있습니다.
4. **24kHz 스튜디오 뉴럴 음성 합성 (`gemini-3.1-flash-tts-preview`)**:
   * Director's Chair 프롬프팅과 5종의 스튜디오 보이스(`Charon`, `Kore`, `Fenrir`, `Aoede`, `Puck`)를 지원하며, Gemini가 반환하는 16-bit 24kHz Raw PCM 오디오 스트림을 인메모리 WAV 헤더와 결합(`pcm16_to_wav_bytes`)하여 브라우저에서 끊김 없이 재생합니다.

---

### 3.3. 듀얼 옵저버빌리티 엔진: Splunk Enterprise + OpenObserve 오픈소스 통합
1. **자연어 → Splunk SPL 4종 자동 컴파일러 (`openjarvis_splunk/splunk/nl2spl.py`)**:
   * **기본 시계열 집계**: `index="..." sourcetype="..." earliest=-7d@h latest=now | timechart span=1h ...`
   * **Splunk Native `predict`**: Kalman 필터 상태 공간 시계열 예측 (`algorithm=LLP5 future_timespan=24 holdback=0 period=24 upper95=upper95 lower95=lower95`)
   * **Splunk `anomalydetection`**: `method=iqr action=annotate` + `eventstats` 이동 `Z-Score` 결합 탐지
   * **Splunk MLTK**: `| fit StateSpaceForecast "value" output_metadata=true future_timespan=24 period=24 conf_interval=95 into app:jarvis_..._model`
2. **OpenObserve 오픈소스 클론(`vendor/openobserve`) 및 DataFusion SQL/VRL/PromQL 컴파일러 (`openjarvis_splunk/openobserve/connector.py`)**:
   * `https://github.com/openobserve/openobserve.git` 저장소를 `vendor/openobserve`에 클론하여 연동했습니다.
   * **Apache DataFusion 시계열 집계 SQL**: `SELECT histogram(_timestamp, '1 hour') AS zo_sql_key, AVG(...) AS value FROM "..." WHERE _timestamp >= NOW() - INTERVAL '7 days' GROUP BY zo_sql_key ORDER BY zo_sql_key ASC`
   * **DataFusion Window Anomaly SQL**: `AVG(value) OVER (ORDER BY zo_sql_key ROWS BETWEEN 24 PRECEDING AND 1 PRECEDING)` 윈도우 함수 기반 이상치 추출
   * **VRL (Vector Remap Language) 인제스트 스크립트**: 스트림 수집 시 실시간 파생 필드 및 심각도 태그 변환 함수 자동 생성
   * **PromQL 메트릭 쿼리** 및 **예측/SOAR 결과 자동 인제스트(`/api/{org}/{stream}_predictions/_json`)** 지원
3. **범용 Sigma 보안 탐지 룰(YAML) 자동 생성 (`openjarvis_splunk/splunk/causal_sigma.py`)**:
   * 이기종 SIEM 어디에나 즉시 배포 가능한 표준 Sigma YAML 탐지 룰과 MITRE ATT&CK 태그를 동시 생성합니다.

---

### 3.4. `realagin.tistory.com/38` 기반 5계층 통합 보안 로그 아키텍처 및 킬체인 상관분석
블로그 포스트 **[보안시스템구축 | 9. 스플렁크(splunk)를 활용한 통합 로그 시스템 이해와 구축]**의 5대 보안 계층과 설정 파일을 완벽히 구현했습니다:

1. **Tier 1 — pfSense 방화벽 (`index="fw_pfsense"`, `sourcetype="pfsense:syslog"`)**:
   * `Status > System Logs > Settings` 원격 Syslog(**UDP 514**)를 통해 방화벽 `filterlog` 차단(`block`) 패킷 수집
2. **Tier 2 — pfSense Snort / Suricata IPS (`index="ips_suricata"`, `sourcetype="suricata:eve"`)**:
   * 외부 Kali Linux 포트 스캔 및 익스플로잇 페이로드 인라인 `Drop` 이벤트 수집
3. **Tier 3 — Security Onion Sguild IDS (`index="ids_sguild"`, `sourcetype="securityonion:sguild"`)**:
   * `/var/log/nsm/securityonion/sguild.log`에 기록되는 `"Alert Received"` 침입 탐지 이벤트를 **`/etc/syslog-ng/syslog-ng.conf`**(`config/splunk_infra/syslog-ng.conf`)로 실시간 필터링하여 Splunk(**UDP 5140**) 및 OpenObserve(**TCP 5514**)로 동시 전송
4. **Tier 4 — Linux 시스템 인증 감사 로그 (`index="linux_audit"`, `sourcetype="linux_secure"`)**:
   * `/var/log/auth.log`의 SSH 무차별 대입(`Failed password`, `Invalid user`) 로그를 **Splunk Universal Forwarder**의 **`/opt/splunkforwarder/etc/system/local/inputs.conf`**(`config/splunk_infra/inputs.conf`)로 수집하여 **TCP 9997** 포트로 포워딩
5. **Tier 5 — Nginx & ModSecurity WAF 웹 로그 (`index="web_nginx"`, `sourcetype="nginx:plus:access"`)**:
   * `/var/log/nginx/access.log`, `error.log`, `/var/log/modsec_audit.log`의 SQL Injection(`Rule 942100`) 및 XSS `403` 차단 로그를 Universal Forwarder로 수집
6. **5단계 킬체인(Kill-Chain) 타임라인 & MITRE ATT&CK 매핑 & 5계층 리드-래그(Lead-Lag) 인과 상관 행렬**:
   * 공격자 IP(`203.0.113.45`)의 5단계 침투 경로를 `Reconnaissance (T1046)` → `Initial Access (T1190)` → `Execution (T1059)` → `Credential Access (T1110.001)` → `Collection & Exfiltration (T1505.003)`으로 자동 매핑합니다.
   * 5개 계층 간 동시 상관계수(Pearson $r$) 및 1시간 선행 상관계수(Lead-Lag-1 $r$)를 계산하여 어느 계층의 이상 스파이크가 선행 원인인지 백분율(`%`)로 규명합니다.

---

### 3.5. 온디바이스 시계열 머신러닝 예측 파이프라인 (`openjarvis_splunk/ml/forecaster.py`)
`ml-best-practices` 가이드라인을 엄격히 준수하여 순수 벡터화 NumPy 엔진으로 구현되었습니다:

1. **결측치(NULL/NaN) 빈도 감사 및 시계열 선형 보간**:
   * 전체 168시간 시계열에서 결측치 개수와 비율(`%`), 발생 시각을 먼저 감사한 뒤 시간 연속성을 해치지 않도록 선형 보간(`np.interp`)을 수행합니다.
2. **단위근 정상성(ADF $t$-통계량) 및 24시간 일주기 계절성 검정**:
   * 1차 차분 회귀 기반 단위근 검정 통계량($t$-stat vs 5% 임계치 `-2.86`)과 24시간 지연 자기상관계수를 검정하고, 그 결과를 바탕으로 16개 파생 피처(`lag_1h~24h`, `rolling_mean/std_6h/24h`, `first_diff_1h`, Fourier 조화 함수 `sin/cos 24h, 12h`, 주말 더미, 추세 인덱스)를 생성합니다.
3. **데이터 누수(Leakage) 방지를 위한 엄격한 시간순 분할 (Chronological Split)**:
   * 스케일링 전에 반드시 시간 순서대로 **`Train (70%)` → `Validation (15%)` → `Test (15%)`** 분할을 먼저 수행하며, `NumpyStandardScaler`는 오직 **`Train` 세트에만 적합(Fit)**한 뒤 `Validation`과 `Test`에 변환(Transform)만 적용합니다.
4. **5종 시계열 예측 모델 경쟁 벤치마크 및 95% 부트스트랩 신뢰구간(CI)**:
   * `Baseline_SeasonalNaive` (24시간 계절성 지연 베이스라인)
   * `Splunk_Kalman_LLP5` (Splunk `predict` 호환 상태 공간 필터)
   * `Ridge_Harmonic_Forecaster` (L2 정규화 Cholesky/SVD 푸리에 조화 회귀)
   * `RandomForest_Lag_Forecaster` (비선형 그라디언트 부스팅 결정 트리 앙상블)
   * **`Jarvis_SuperEnsemble_Stack`** (오차 분산 역수 $w_i \propto 1/\sigma_i^2$ 가중치로 Kalman + Ridge + GBDT를 결합한 슈퍼 러너 스택 앙상블)
   * 120회 부트스트랩 리샘플링으로 `RMSE`와 `MAE`의 **95% 신뢰구간**을 산출하고, 최적 모델을 전체 데이터로 재학습하여 향후 `H`시간 예측치와 95% 예측 밴드(`lower_95`, `upper_95`)를 생성합니다.
5. **STL 3성분 분해 (Trend · Diurnal Seasonal · Residual) 및 Durbin-Watson 잔차 진단**:
   * 시계열을 장기 추세, 24시간 일주기 계절성 파동, 불규칙 잔차 스파이크로 분해하여 차트에서 토글로 확인할 수 있으며, 잔차의 **Durbin-Watson 자기상관 통계량**과 **평균 편향(Mean Bias)**을 진단합니다.

---

### 3.6. Jev (TypeSafe AI) System-One 예측 판단 및 자율 SOAR 방어 (`openjarvis_splunk/ml/jev_judgment.py`, `soar_responder.py`)
1. **Jev 3대 RLCD 확률적 판단 프리미티브 & 온라인 Brier Score 보정**:
   * **`Choice`**: 상황별 최적 방어/운영 조치(`PFSENSE_EASYRULE_BLOCK_AND_SURICATA_DROP`, `FAIL2BAN_SSH_LOCKOUT_AND_MODSEC_PARANOIA`, `SGUILD_PCAP_FORENSIC_CAPTURE`, `AUTO_SCALE_OUT_NODES`, `CANARY_ROLLBACK_CIRCUIT_BREAK`)에 대한 소프트맥스 확률 분포와 신뢰도 산출
   * **`Noul`**: ① 예측 구간 내 SLA 임계치 초과 확률, ② 즉각 자동 방어/스케일링 실행 필요 확률, ③ 단순 일주기 노이즈가 아닌 구조적 침해/장애일 확률을 보정된 `0.0 ~ 1.0` 확률로 산출
   * **`Score`**: `0.0 ~ 10.0` 루브릭 기반 운영 위험도 점수 및 자율 실행 정책 등급(`TIER_1_AUTONOMOUS_EXECUTION` 등) 판정
   * **온라인 RLCD Brier 보정 루프 (`/api/jev/feedback`)**: 분석가의 `정탐(TP)` / `오탐(FP)` 피드백을 SQLite에 누적하여 Brier Score와 경험적 오차 기반 로짓 보정(`calibration_logit_shift`)을 실시간 반영합니다.
2. **반사실적(Counterfactual) What-If 방어 효과 시뮬레이션**:
   * SOAR 조치를 집행했을 때의 위험 확률 감소폭과 **방어 조치 후 완화 예측 곡선(보라색 점선)**을 시계열 차트에 동시에 오버레이합니다.
3. **음성 및 원클릭 자율 SOAR 방어 플레이북 실행기 + 원클릭 롤백 (`rollback_playbook`)**:
   * HUD 버튼 클릭 또는 *"자비스, 공격자 IP 즉시 차단하고 자동 방어 실행해줘"* 음성 명령 시 실제 방화벽/IPS/Fail2Ban/K8s 제어 명령어를 즉시 실행하고, 필요 시 **`/api/soar/rollback/{execution_id}`** 를 통해 `easyrule unblock`, `fail2ban unbanip` 등 원복 명령을 즉시 수행합니다.
4. **24/7 자율 센티넬 순찰(30초 주기) 및 감사 보고서(`.md`) 원클릭 다운로드**:
   * 30초 주기로 5계층 보안 로그를 자동 순찰하며, 언제든 전체 분석·예측·Jev 판단·SPL/SQL·MITRE 킬체인이 정리된 마크다운 감사 보고서를 다운로드할 수 있습니다.

---

### 3.7. v3.0 엔터프라이즈 영속성 · 실시간 로그 인제스트 게이트웨이 · WebSocket 텔레메트리 버스
1. **SQLite WAL 영속 상태 저장소 (`openjarvis_splunk/core/storage.py`)**:
   * `data/openjarvis_sentinel.db` (WAL 모드)에 대화 이력(`conversation_turns`), 학습 트레이스(`execution_traces`), SOAR 집행 및 롤백 이력(`soar_audit_log`), 실시간 수집 원시 로그(`ingested_logs`), Jev 피드백(`jev_feedback`)을 서버 재시작 후에도 영구 보존합니다.
2. **실시간 5계층 원시 보안 로그 파서 & 인제스트 게이트웨이 (`openjarvis_splunk/splunk/log_ingestor.py`, `/api/ingest/logs`)**:
   * pfSense `filterlog`, Suricata `drop`, Security Onion `sguild` (`Alert Received`), Linux `/var/log/auth.log`, Nginx/ModSecurity 원시 로그를 즉시 파싱하여 `src_ip`, `dst_ip`, `dst_port`, `action`, `severity`, MITRE ATT&CK 기법으로 정규화하고 SQLite와 OpenObserve에 동시 적재합니다.
### 3.8. v4.0 "Apex Sentinel Edition" 차세대 통계·의사결정·위협 인텔리전스 고도화
1. **분포 무관 Split-Conformal 예측 구간 보정 (`conformal_prediction`)**:
   * 가우시안 정규성 가정에 의존하지 않고 Out-of-Sample 비순응 점수($s_i = |y_i - \hat{y}_i|$)의 경험적 분위수를 계산하여 유한 표본 커버리지($\mathbb{P}(Y_{t+h} \in \hat{C}_{1-\alpha}) \ge 1-\alpha$)를 보장하는 **95% 예측 밴드** 및 **80% 인터데실 분위수(`P10`, `P50`, `P90`)**, 그리고 **Winkler Interval Score**를 산출합니다.
2. **양방향 Tabular CUSUM / Page-Hinkley 구조적 레짐 변화점(Change-Point) 탐지 및 Spectral SNR (`change_point_and_spectral`)**:
   * 비계절화 잔차 추세에 대해 누적합($S_t^+, S_t^-$) 드리프트 통계량과 스펙트럼 신호대잡음비(dB)를 계산하고 HUD 차트의 3번째 모드(**`🌊 CUSUM 레짐 변화점 & 드리프트 보기`**)로 시각화합니다.
3. **Jev Shannon 의사결정 엔트로피 & 재무 기대손실(Cost-Loss EV / RODA ROI%) 매트릭스 (`uncertainty_quantification`, `cost_benefit_analysis`)**:
   * 조치 확률 분포의 Shannon 엔트로피($H(A)$ bits), Top-1 vs Top-2 결정 마진, 미조치 시 기대 피해액(KRW) 대비 SOAR 자동 방어 집행 시 **순 기대손실 예방액(Net EV Saved KRW)** 및 **방어 투자수익률(RODA ROI %)**을 정량화합니다.
4. **OASIS STIX 2.1 위협 인텔리전스 번들 & 동적 Suricata IPS `.rules` 합성 & 표준 인제스트 호환 (`POST /services/collector/event`, `POST /api/default/{stream}/_json`, `GET /api/secops/stix`)**:
   * 상관분석된 공격자 IP와 MITRE ATT&CK 기법에 맞춰 즉시 배포 가능한 Suricata 인라인 `drop ip` 시그니처와 OASIS STIX 2.1 JSON 번들을 자동 생성하며, 실제 Splunk Universal Forwarder HEC 및 OpenObserve Bulk JSON 와이어 프로토콜 인제스트를 수용합니다.
5. **v5.0 "Autonomous Cyber-Defense Singularity Edition" 고도화**:
   * **Tukey HSD 통계적 유의성 티어링 (`statistical_tier`, `tukey_q_stat`, `paired_p_value`)**: 5종 시계열 예측 모델 간 Studentized Range $q$-통계량과 쌍대 $p$-값을 검정하여 최우수 동등 그룹(`Tier 1 (Top Equivalent)`)을 판별합니다.
   * **Exact Marginal Shapley (SHAP) 로컬 피처 기여도 (`shapley_explanation`)**: 예측 호라이즌에 대해 16개 시계열 피처 각각의 상향(`UPWARD_PUSH`) 및 하향(`DOWNWARD_PULL`) 기여도를 계산하고 4번째 차트 뷰(**`🧬 Shapley(SHAP) 피처 기여도 분석 보기`**)로 시각화합니다.
   * **Jev 다목적 파레토 프론티어 (`pareto_frontier`)**: 모든 후보 조치에 대해 위험 감소율(`%`), 집행 비용(KRW), 지연 영향(`ms`), 순 기대가치(Net EV)를 다목적 파레토 최적성으로 평가합니다.
   * **UEBA 엔티티 행동 위험 그래프 (`ueba_entity_risk`), Google Chronicle YARA-L 2.0 탐지 룰, OpenTelemetry Collector (`POST /v1/logs`), Prometheus OpenMetrics (`GET /metrics`)**: 15-타겟 멀티 컴파일러와 표준 옵저버빌리티 프로토콜을 완비합니다.
6. **v6.0 "Omni-SIEM & Probabilistic Bandit Sovereign Edition" 고도화**:
   * **Population Stability Index (PSI), 1D Wasserstein 분포 드리프트 및 Proper Scoring CRPS (`drift_and_proper_scoring`)**: 학습(`Train`) 분포 대비 평가(`Eval`) 분포의 공변량 드리프트(PSI, Wasserstein 거리) 및 확률 분포 예측 오차(Continuous Ranked Probability Score, CRPS)를 실시간 계산합니다.
   * **Beta-Bernoulli Thompson Sampling + UCB95 컨텍스추얼 밴딧 & ECE (`contextual_bandit`)**: 각 SOAR 후보 조치의 사후 베타 분포($\text{Beta}(\alpha_i, \beta_i)$) 평균과 95% 상한 신뢰구간(UCB95), 기대 보정 오차(Expected Calibration Error, ECE)를 산출합니다.
   * **18-타겟 Omni-SIEM / eBPF / IaC 멀티 컴파일러 & OpenAPI 3.1.0 명세 (`GET /api/openapi.json`)**: Microsoft Sentinel `KQL`, CNCF `Falco eBPF` 커널 런타임 보안 룰, `Terraform` Cloudflare Zero-Trust WAF 자동 격리 코드(`.tf`)를 추가하여 총 18개 타겟을 단일 음성 명령으로 동시 컴파일합니다.
7. **v7.0 "Quantum-Fractal & eBPF Zero-Trust Apex Edition" 고도화**:
   * **Rescaled-Range (R/S) Hurst 지수($H$) & Sample Entropy 프랙탈 동역학 (`fractal_dynamics`)**: 시계열의 장기 기억성($H > 0.55$) vs 평균 회귀성($H < 0.45$)과 비선형 복잡도(Sample Entropy bits), 본질적 예측 가능성(`intrinsic_forecastability_pct`)을 정량화합니다.
   * **극단값 이론(EVT Generalized Pareto) 99% Tail-Risk $\text{VaR}_{99}$ / $\text{CVaR}_{99}$ & Kelly 최적 배분 (`tail_risk_evt`)**: 블랙스완 급증 상황에서 상위 1% 극단 꼬리 손실($\text{CVaR}_{99}$)과 SOAR 방어 후 꼬리 위험 감소폭, Kelly Criterion 최적 리소스 배분율(`kelly_allocation_pct`)을 산출합니다.
   * **21-타겟 Omni-Compiler (Linux XDP/eBPF C 커널 필터, Elastic EQL, K8s Calico GlobalNetworkPolicy 추가) & 글로벌 규제 준수 자동 매핑 (`compliance_controls`)**: NIST CSF 2.0, ISO/IEC 27001:2022, PCI-DSS v4.0, KISA ISMS-P 통제 항목 준수율을 자동 검증합니다.
8. **v8.0 "Nash Game-Theoretic & 24-Target Autonomous Cyber-Sovereign Edition" 고도화**:
   * **Discrete Fourier 스펙트럼 피리오도그램 (`periodogram_bins`) & 6-모드 인터랙티브 차트**: 후보 주기(`168h, 84h, 48h, 24h, 12h, 8h, 6h, 4h`)별 스펙트럼 파워 밀도를 추출하고 6번째 차트 뷰(**`📡 FFT 스펙트럼 피리오도그램(주파수 파워) 보기`**)로 시각화합니다.
   * **Stackelberg / Nash 제로섬 미니맥스 사이버 방어 게임 균형 (`game_theoretic_equilibrium`)**: 공격자 전술 혼합 전략(`T1046, T1190, T1110, T1505`)과 방어자 리더 혼합 전략 간의 미니맥스 생존율(`minimax_defense_survival_pct`) 및 Nash 후회 상한(`nash_regret_bound`)을 계산합니다.
   * **MITRE D3FEND 방어 카운터메저 온톨로지 (`d3fend_countermeasures`) & 24-타겟 Omni-Compiler**: 각 ATT&CK 공격 기법에 대응하는 MITRE D3FEND 방어 기법(`D3-NTA, D3-ITF, D3-PSA, D3-AL, D3-ALF`)을 자동 매핑하며, **OCSF v1.1.0 Detection Finding (JSON)**, **Ansible SOAR 자동 격리 플레이북 (YAML)**, **AWS Cedar Zero-Trust Policy-as-Code**를 추가하여 총 24종 타겟을 동시 생성합니다.
9. **v9.0 "Wavelet-Chaos & 27-Target Autonomous Cyber-Hyperion Edition" 고도화**:
   * **3-Level Dyadic Haar 이산 웨이블릿 변환(DWT) & Rosenstein 최대 랴푸노프 지수 (`wavelet_and_chaos`)**: 시계열을 `D1 (2h)`, `D2 (4h)`, `D3 (8h)` 고주파 버스트 디테일과 `A3 (8h+)` 기저 추세 에너지로 다중해상도 분해하고, 위상 궤적 발산율($\lambda_{\max}$)을 계산하여 7번째 차트 뷰(**`🌀 Haar 웨이블릿(DWT) 다중해상도 에너지 보기`**)로 시각화합니다.
   * **1차 은닉 마르코프 킬체인(HMM Viterbi 사후 분포 `markov_kill_chain`)**: 관측된 5계층 침투 징후로부터 공격자의 차기 전술 전이 확률 분포(`TA0043 -> TA0001 -> TA0006 -> TA0009 -> TA0010`)를 추정합니다.
   * **27-타겟 Omni-Compiler & 전수 벤치마크 API (`GET /api/benchmark`)**: **Cilium Tetragon eBPF Kprobe TracingPolicy (`Sigkill`)**, **AWS WAFv2 WebACL Rule (JSON)**, **Zeek (Bro) NSM Autonomous NetControl 스크립트 (`.zeek`)** 를 추가하여 총 27종 타겟을 동시 컴파일하며, 7대 핵심 지표 전수 ML/Conformal/프랙탈 벤치마크 스위트 API를 제공합니다.
10. **v10.0 "Omni-Sovereign 30-Target & Causal-POMDP Singularity Edition" 고도화**:
   * **5계층 Granger 인과성 F-검정 (`granger_f_stat`, `granger_p_value`) & 방향성 전달 엔트로피 (`transfer_entropy_bits`)**: 계층 $X$의 과거 정보가 계층 $Y$의 예측 분산을 얼마나 줄이는지 VAR(1) vs AR(1) 잔차 제곱합 비율로 검정합니다.
   * **3-Step 할인 POMDP 벨만 가치 반복 (`pomdp_planner`, $\gamma = 0.92$) & 8-모드 인터랙티브 차트**: 다단계 누적 보상 $Q^*(b, a)$를 계산하고 8번째 차트 뷰(**`🔮 HMM 전술 전이 확률 & POMDP 벨만 가치 보기`**)로 시각화합니다.
   * **30-타겟 Omni-Compiler & 심층 헬스 프로브 (`GET /api/healthz/deep`)**: **CrowdStrike Falcon LogScale FQL**, **CNCF OPA Rego Gatekeeper Policy**, **Istio Service Mesh `AuthorizationPolicy`** 를 추가하여 총 **30종** 타겟을 단일 음성 명령으로 동시 컴파일하며, 상단 헤더의 **`🏆 7대 지표 전수 벤치마크`** 원클릭 실행 버튼을 제공합니다.

---

## 4. 검증 및 성능 지표 (Verification & Acceptance Criteria)

* **단위 및 통합 테스트 (`tests/test_platform.py`)**:
  * `test_nl2spl_and_rbac_safety`: Splunk SPL 4종 및 OpenObserve DataFusion SQL/VRL/PromQL 생성, RBAC 위험 명령어 차단, OpenObserve 예측 인제스트 검증 통과
  * `test_ml_forecasting_best_practices`: 결측치 2건 선형 보간, 70/15/15 시간순 분할 후 스케일링, 5종 모델(`Jarvis_SuperEnsemble_Stack` 포함) 95% CI 산출, STL 48시간 분해 및 Durbin-Watson 진단 검증 통과
  * `test_realtime_anomaly_detection_and_voice_briefing`: 3중 합의 이상 탐지, Jev System-One(`Choice`·`Score`·`Noul` + Counterfactual 곡선), `realagin.tistory.com/38` 5계층 토폴로지(`inputs.conf`, `syslog-ng.conf`), SOAR 플레이북 실행, Kali 5계층 공격 시뮬레이션, 멀티턴 대화 문맥 계승, 5계층 인과 상관 행렬 및 Sigma 룰 생성, 음성 명령 자동 SOAR 집행 검증 통과
  * `test_v3_persistence_ingestor_soar_rollback_and_jev_feedback`: SQLite WAL 5테이블 영속성, 5계층 원시 로그 파싱, Jev 온라인 Brier Score 피드백 보정, SOAR 실행 및 롤백(`ROLLED_BACK`), v3.0 비동기 FastAPI 핸들러 검증 통과
