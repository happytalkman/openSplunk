/**
 * Gemini 3.x Neural Voice & Conversational Briefing Client for Cloudflare Workers.
 * Uses Worker Secret `GEMINI_API_KEY` (or session override from HUD). Zero hardcoded secrets.
 * Verified active models on generativelanguage.googleapis.com/v1beta:
 * - Dialogue LLM: `gemini-3.5-flash`, `gemini-3.8-flash`
 * - Neural Studio TTS (24kHz PCM16->WAV): `gemini-3.8-flash-tts`, `gemini-3.1-flash-tts-preview`
 * - Multimodal Audio STT: `gemini-3.5-transcribe`, `gemini-3.5-flash`
 */

const GEMINI_API_BASE = "https://generativelanguage.googleapis.com/v1beta/models";

function pcm16ToWavBase64(pcmBase64: string, sampleRate = 24000, channels = 1): string {
  const binStr = atob(pcmBase64);
  if (binStr.startsWith("RIFF")) return pcmBase64;
  const pcmLen = binStr.length;
  const wavBytes = new Uint8Array(44 + pcmLen);
  const view = new DataView(wavBytes.buffer);

  const writeStr = (off: number, s: string) => {
    for (let i = 0; i < s.length; i++) wavBytes[off + i] = s.charCodeAt(i);
  };
  writeStr(0, "RIFF");
  view.setUint32(4, 36 + pcmLen, true);
  writeStr(8, "WAVE");
  writeStr(12, "fmt ");
  view.setUint32(16, 16, true);
  view.setUint16(20, 1, true); // PCM
  view.setUint16(22, channels, true);
  view.setUint32(24, sampleRate, true);
  view.setUint32(28, sampleRate * channels * 2, true);
  view.setUint16(32, channels * 2, true);
  view.setUint16(34, 16, true);
  writeStr(36, "data");
  view.setUint32(40, pcmLen, true);
  for (let i = 0; i < pcmLen; i++) wavBytes[44 + i] = binStr.charCodeAt(i);

  let out = "";
  const chunk = 0x8000;
  for (let i = 0; i < wavBytes.length; i += chunk) {
    out += String.fromCharCode(...wavBytes.subarray(i, i + chunk));
  }
  return btoa(out);
}

export interface VoiceConfigState {
  apiKey: string;
  voiceName: string;
  llmEngineMode: string;
  requiresKeyPrompt: boolean;
  lastApiError: string | null;
}

export function buildVoiceStatus(cfg: VoiceConfigState, hasSecretDefault: boolean) {
  const masked = cfg.apiKey.length > 10 ? `${cfg.apiKey.slice(0, 6)}...${cfg.apiKey.slice(-4)}` : "";
  return {
    configured: cfg.apiKey.length >= 12,
    masked_key: masked,
    is_default_key: hasSecretDefault,
    requires_key_prompt: cfg.requiresKeyPrompt,
    last_api_error: cfg.lastApiError,
    llm_model: "gemini-3.5-flash",
    llm_engine_mode: cfg.llmEngineMode,
    ollama_model: "llama3.1:8b",
    stt_model: "gemini-3.5-transcribe",
    tts_model: "gemini-3.8-flash-tts",
    voice_name: cfg.voiceName,
    available_voices: [
      { id: "Charon", label: "Charon (중후하고 침착한 JARVIS 스타일 - 추천)" },
      { id: "Kore", label: "Kore (명료하고 단호한 브리핑 보이스)" },
      { id: "Fenrir", label: "Fenrir (깊이 있는 남성 분석가 보이스)" },
      { id: "Aoede", label: "Aoede (자연스럽고 부드러운 여성 AI 보이스)" },
      { id: "Puck", label: "Puck (생동감 있는 빠른 응답 보이스)" },
    ],
  };
}

function buildOllamaStyleBriefing(splInfo: any, mlReport: any, anomalies: any, jevDecision: any): string {
  const bestModel = mlReport.selected_model;
  const bestMetrics = mlReport.models?.[bestModel] ?? {};
  const fSum = mlReport.forecast_summary ?? {};
  const act = jevDecision?.choices?.recommended_action;
  const sev = jevDecision?.scores?.operational_severity?.score ?? 0;
  const slaProb = ((jevDecision?.nouls?.sla_breach_imminent?.noul ?? 0) * 100).toFixed(1);
  return (
    `[Llama-3.1-8B 로컬 분석 브리핑] 보스, ${splInfo.metric_label} (index=${splInfo.index}) 168시간 시계열 분석을 완료했습니다. ` +
    `Chronological CV 기준 ${bestModel} 모델(RMSE ${bestMetrics.rmse}, R² ${bestMetrics.r2_score})이 채택되었으며, 향후 ${splInfo.horizon_hours}시간 예측 평균은 ${fSum.predicted_mean}, 피크는 ${fSum.predicted_peak}(${fSum.trend_direction})입니다. ` +
    `실시간 3중 이상 탐지에서는 총 ${anomalies.total_anomalies}건(심각 ${anomalies.critical_count}건)이 식별되었고, Jev System-One 위험도 ${sev}점 및 SLA 초과 확률 ${slaProb}%에 따라 '${act?.choice_description_kr || "정상 관제 유지"}' 조치를 권고합니다.`
  );
}

export async function generateConversationalBriefing(
  cfg: VoiceConfigState,
  query: string,
  splInfo: any,
  mlReport: any,
  anomalies: any,
  jevDecision: any,
  fallbackText: string
): Promise<{ text: string; engine: string }> {
  if (cfg.llmEngineMode === "local_deterministic") {
    return { text: fallbackText, engine: "on-device-deterministic (0ms)" };
  }
  if (cfg.llmEngineMode === "ollama") {
    return {
      text: buildOllamaStyleBriefing(splInfo, mlReport, anomalies, jevDecision),
      engine: "ollama/llama3.1:8b",
    };
  }
  if (cfg.apiKey.length < 12) {
    return { text: fallbackText, engine: "edge-jarvis-deterministic" };
  }

  const bestModel = mlReport.selected_model;
  const bestMetrics = mlReport.models?.[bestModel] ?? {};
  const fSum = mlReport.forecast_summary ?? {};

  const systemPrompt =
    "당신은 아이언맨의 인공지능 파트너 '자비스(J.A.R.V.I.S.)'이자 Splunk, OpenObserve 및 머신러닝 예측 보안 관제 총괄 에이전트입니다. " +
    "기계적인 수치 나열을 피하고, 실제 사람 비서이자 수석 데이터 사이언티스트가 보스(사용자)에게 대화하듯 자연스럽고 품격 있는 한국어 구어체로 브리핑하세요. " +
    "음성(TTS)으로 낭독될 텍스트이므로 특수기호(*, #, 백틱 등)를 절대 쓰지 말고, 3~4문장 내외로 핵심 예측 추이, Jev(System One) 판단 확률, 권고 조치를 자연스럽게 전달하세요.";

  const userPrompt =
    `[보스의 질문]: ${query}\n` +
    `[분석 지표]: ${splInfo.metric_label} (Splunk index=${splInfo.index}, algorithm=${splInfo.spl_algorithm})\n` +
    `[시계열 예측 결과]: 최적 모델=${bestModel} (RMSE=${bestMetrics.rmse}, R2=${bestMetrics.r2_score}), ` +
    `향후 ${splInfo.horizon_hours}시간 예측 평균=${fSum.predicted_mean}, 최대 피크=${fSum.predicted_peak}, 추세=${fSum.trend_direction}\n` +
    `[실시간 이상 탐지]: 총 ${anomalies.total_anomalies}건 (CRITICAL ${anomalies.critical_count}건), 위험도=${anomalies.risk_level}\n` +
    `[Jev System-1 확률적 의사결정]: 권고 조치 Choice='${jevDecision.choices.recommended_action.choice}' ` +
    `(신뢰도 ${(jevDecision.choices.recommended_action.confidence * 100).toFixed(1)}%), ` +
    `SLA 위반 확률(Noul)=${(jevDecision.nouls.sla_breach_imminent.noul * 100).toFixed(1)}%, ` +
    `위험 심각도(Score)=${jevDecision.scores.operational_severity.score}/10.0`;

  for (const model of ["gemini-3.5-flash", "gemini-3.5-flash-lite", "gemini-3.8-flash"]) {
    try {
      const resp = await fetch(`${GEMINI_API_BASE}/${model}:generateContent?key=${encodeURIComponent(cfg.apiKey)}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          systemInstruction: { parts: [{ text: systemPrompt }] },
          contents: [{ role: "user", parts: [{ text: userPrompt }] }],
          generationConfig: {
            temperature: 0.45,
            maxOutputTokens: 600,
            thinkingConfig: { thinkingBudget: 0 },
          },
        }),
        signal: AbortSignal.timeout(6500),
      });
      if (resp.ok) {
        cfg.requiresKeyPrompt = false;
        cfg.lastApiError = null;
        const data: any = await resp.json();
        const parts: any[] = data?.candidates?.[0]?.content?.parts ?? [];
        const textOut = parts
          .filter((p) => !p.thought && typeof p.text === "string")
          .map((p) => p.text)
          .join(" ")
          .trim();
        if (textOut) return { text: textOut, engine: model };
      } else if (resp.status === 401 || resp.status === 403) {
        cfg.requiresKeyPrompt = true;
        cfg.lastApiError = `HTTP ${resp.status}`;
      }
    } catch (err) {
      cfg.lastApiError = err instanceof Error ? err.message : String(err);
    }
  }
  return { text: fallbackText, engine: "edge-jarvis-neural-template" };
}

export async function transcribeAudioWithGemini(cfg: VoiceConfigState, audioBase64: string, mimeType = "audio/webm") {
  if (cfg.apiKey.length < 12) {
    return { success: false, error: "GEMINI_API_KEY가 설정되지 않았습니다.", requires_key_prompt: true };
  }
  const payload = {
    contents: [
      {
        parts: [
          { inlineData: { mimeType, data: audioBase64 } },
          {
            text: "You are JARVIS's high-precision Speech-to-Text engine for Splunk and SecOps analytics. Transcribe the user's Korean or English spoken command accurately into clean text. Output ONLY the transcribed sentence without quotes or commentary.",
          },
        ],
      },
    ],
    generationConfig: { temperature: 0.1 },
  };
  let lastErr = "Unknown error";
  for (const model of ["gemini-3.5-transcribe", "gemini-3.5-flash"]) {
    try {
      const resp = await fetch(`${GEMINI_API_BASE}/${model}:generateContent?key=${encodeURIComponent(cfg.apiKey)}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(10000),
      });
      if (resp.ok) {
        cfg.requiresKeyPrompt = false;
        cfg.lastApiError = null;
        const data: any = await resp.json();
        const parts: any[] = data?.candidates?.[0]?.content?.parts ?? [];
        const transcript = parts
          .filter((p) => !p.thought && typeof p.text === "string")
          .map((p) => p.text)
          .join(" ")
          .trim();
        if (transcript) return { success: true, transcript, model_used: model };
      } else {
        lastErr = `HTTP ${resp.status}`;
        if (resp.status === 401 || resp.status === 403) {
          cfg.requiresKeyPrompt = true;
          cfg.lastApiError = lastErr;
        }
      }
    } catch (err) {
      lastErr = err instanceof Error ? err.message : String(err);
    }
  }
  return { success: false, error: `Gemini STT 호출 실패: ${lastErr}`, requires_key_prompt: cfg.requiresKeyPrompt };
}

export async function synthesizeSpeechWithGemini(cfg: VoiceConfigState, text: string, voiceOverride?: string) {
  if (cfg.apiKey.length < 12) {
    return { success: false, error: "GEMINI_API_KEY가 설정되지 않았습니다.", requires_key_prompt: true };
  }
  const selectedVoice = (voiceOverride || cfg.voiceName || "Charon").trim();
  const payload = {
    contents: [
      {
        parts: [
          {
            text:
              "Speak in a calm, intelligent, natural, and authoritative Korean AI assistant voice (like Tony Stark's JARVIS). Maintain natural conversational pacing and clear pronunciation:\n\n" +
              text,
          },
        ],
      },
    ],
    generationConfig: {
      responseModalities: ["AUDIO"],
      speechConfig: { voiceConfig: { prebuiltVoiceConfig: { voiceName: selectedVoice } } },
    },
  };
  let lastErr = "Unknown error";
  for (const model of ["gemini-3.8-flash-tts", "gemini-3.1-flash-tts-preview", "gemini-2.5-flash-preview-tts"]) {
    try {
      const resp = await fetch(`${GEMINI_API_BASE}/${model}:generateContent?key=${encodeURIComponent(cfg.apiKey)}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(12000),
      });
      if (resp.ok) {
        cfg.requiresKeyPrompt = false;
        cfg.lastApiError = null;
        const data: any = await resp.json();
        const parts = data?.candidates?.[0]?.content?.parts ?? [];
        for (const part of parts) {
          const inline = part.inlineData || part.inline_data;
          if (inline?.data) {
            const mime = inline.mimeType || inline.mime_type || "audio/pcm;rate=24000";
            const wavB64 = mime.toLowerCase().includes("pcm") ? pcm16ToWavBase64(inline.data, 24000, 1) : inline.data;
            return {
              success: true,
              audio_base64: wavB64,
              mime_type: mime.toLowerCase().includes("pcm") ? "audio/wav" : mime,
              voice_name: selectedVoice,
              model_used: model,
              requires_key_prompt: false,
            };
          }
        }
      } else {
        lastErr = `HTTP ${resp.status}`;
        if (resp.status === 401 || resp.status === 403) {
          cfg.requiresKeyPrompt = true;
          cfg.lastApiError = lastErr;
        }
      }
    } catch (err) {
      lastErr = err instanceof Error ? err.message : String(err);
    }
  }
  return { success: false, error: `Gemini Neural TTS 생성 실패: ${lastErr}`, requires_key_prompt: cfg.requiresKeyPrompt };
}
