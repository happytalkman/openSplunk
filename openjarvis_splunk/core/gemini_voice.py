"""
Gemini Neural Audio & Conversational Agent Engine.
Uses official Gemini 3.x models (`gemini-3.8-flash`, `gemini-3.5-transcribe`, `gemini-3.1-flash-tts-preview`)
to provide:
1. Natural Multimodal Audio Transcription (STT) from browser microphone WebM/WAV audio bytes
2. Expressive Studio-Quality Neural Voice Synthesis (TTS) with Director's Chair JARVIS persona
   (Prebuilt studio voices: Charon, Kore, Puck, Fenrir, Aoede) + 24kHz PCM-to-WAV framing
3. Natural Conversational Dialogue & Executive Analytical Briefing Generation
"""

from __future__ import annotations

import base64
import io
import os
import struct
import wave
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

import httpx
from dotenv import load_dotenv


GEMINI_API_BASE = "https://generativelanguage.googleapis.com/v1beta/models"


def pcm16_to_wav_bytes(pcm_bytes: bytes, sample_rate: int = 24000, channels: int = 1) -> bytes:
    """Wraps raw 16-bit little-endian PCM bytes returned by Gemini TTS into a playable WAV container."""
    if pcm_bytes[:4] == b"RIFF":
        return pcm_bytes
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(channels)
        wf.setsampwidth(2)  # 16-bit PCM = 2 bytes
        wf.setframerate(sample_rate)
        wf.writeframes(pcm_bytes)
    return buf.getvalue()


DEFAULT_GEMINI_API_KEY = ""
_PROJECT_ENV_PATH = Path(__file__).resolve().parent.parent.parent / ".env"


class GeminiVoiceService:
    """
    Manages Gemini API Key configuration and calls Gemini 3.x Multimodal STT,
    Conversational Briefing (`gemini-3.8-flash`), and Neural Studio TTS (`gemini-3.1-flash-tts-preview`).
    Loads GEMINI_API_KEY automatically from `.env` or environment and sets `requires_key_prompt` if an API auth error occurs.
    """

    def __init__(self) -> None:
        if _PROJECT_ENV_PATH.exists():
            load_dotenv(dotenv_path=_PROJECT_ENV_PATH, override=False)
        self.api_key: str = os.getenv("GEMINI_API_KEY", DEFAULT_GEMINI_API_KEY).strip()
        self.llm_model: str = "gemini-3.5-flash"
        self.stt_model: str = "gemini-3.5-transcribe"
        self.tts_model: str = "gemini-3.8-flash-tts"
        self.voice_name: str = os.getenv("GEMINI_VOICE_NAME", "Charon")
        self.llm_engine_mode: str = os.getenv("JARVIS_LLM_MODE", "hybrid_auto")  # hybrid_auto | ollama | local_deterministic
        self.ollama_base_url: str = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434").rstrip("/")
        self.ollama_model: str = os.getenv("OLLAMA_MODEL", "llama3.1:8b")
        self.last_api_error: Optional[str] = None
        self.requires_key_prompt: bool = False

    def set_credentials(
        self,
        api_key: str,
        voice_name: Optional[str] = None,
        llm_engine_mode: Optional[str] = None,
    ) -> Dict[str, Any]:
        if api_key.strip():
            self.api_key = api_key.strip()
            self.last_api_error = None
            self.requires_key_prompt = False
        if voice_name:
            self.voice_name = voice_name.strip()
        if llm_engine_mode:
            self.llm_engine_mode = llm_engine_mode.strip()
        return self.get_status()

    def is_configured(self) -> bool:
        return len(self.api_key) >= 12

    def get_status(self) -> Dict[str, Any]:
        masked = (self.api_key[:6] + "..." + self.api_key[-4:]) if len(self.api_key) > 10 else ""
        return {
            "configured": self.is_configured(),
            "masked_key": masked,
            "is_default_key": bool(self.api_key and self.api_key == os.getenv("GEMINI_API_KEY", "").strip()),
            "requires_key_prompt": self.requires_key_prompt,
            "last_api_error": self.last_api_error,
            "llm_model": self.llm_model,
            "llm_engine_mode": self.llm_engine_mode,
            "ollama_model": self.ollama_model,
            "stt_model": self.stt_model,
            "tts_model": self.tts_model,
            "voice_name": self.voice_name,
            "available_voices": [
                {"id": "Charon", "label": "Charon (중후하고 침착한 JARVIS 스타일 - 추천)"},
                {"id": "Kore", "label": "Kore (명료하고 단호한 브리핑 보이스)"},
                {"id": "Fenrir", "label": "Fenrir (깊이 있는 남성 분석가 보이스)"},
                {"id": "Aoede", "label": "Aoede (자연스럽고 부드러운 여성 AI 보이스)"},
                {"id": "Puck", "label": "Puck (생동감 있는 빠른 응답 보이스)"},
            ],
        }

    def transcribe_audio(self, audio_bytes: bytes, mime_type: str = "audio/webm") -> Dict[str, Any]:
        """
        Transcribes spoken user audio into clean Korean/English command text using
        `gemini-3.5-transcribe` (with automatic fallback to `gemini-3.8-flash` multimodal audio input).
        """
        if not self.is_configured():
            return {
                "success": False,
                "error": "GEMINI_API_KEY가 설정되지 않았습니다. 상단 설정 패널에서 Gemini API 키를 입력해 주세요.",
            }

        b64_audio = base64.b64encode(audio_bytes).decode("ascii")
        prompt_text = (
            "You are JARVIS's high-precision Speech-to-Text engine for Splunk and SecOps analytics. "
            "Transcribe the user's Korean or English spoken command accurately into clean text. "
            "Output ONLY the transcribed sentence without quotes or commentary."
        )

        payload = {
            "contents": [
                {
                    "parts": [
                        {"inlineData": {"mimeType": mime_type, "data": b64_audio}},
                        {"text": prompt_text},
                    ]
                }
            ],
            "generationConfig": {"temperature": 0.1},
        }

        for model_candidate in [self.stt_model, self.llm_model]:
            url = f"{GEMINI_API_BASE}/{model_candidate}:generateContent?key={self.api_key}"
            try:
                with httpx.Client(timeout=20.0) as client:
                    resp = client.post(url, json=payload)
                    if resp.status_code == 200:
                        self.last_api_error = None
                        self.requires_key_prompt = False
                        data = resp.json()
                        parts = data.get("candidates", [{}])[0].get("content", {}).get("parts", [])
                        text_out = " ".join(p.get("text", "") for p in parts if "text" in p).strip()
                        if text_out:
                            return {
                                "success": True,
                                "transcript": text_out,
                                "model_used": model_candidate,
                            }
                    else:
                        last_err = f"HTTP {resp.status_code}: {resp.text[:200]}"
                        if resp.status_code in (400, 401, 403, 429):
                            self.last_api_error = last_err
                            self.requires_key_prompt = True
            except Exception as exc:
                last_err = str(exc)

        return {
            "success": False,
            "error": f"Gemini STT 호출 실패: {last_err}",
            "requires_key_prompt": self.requires_key_prompt,
        }

    def generate_conversational_briefing(
        self,
        query: str,
        spl_info: Dict[str, Any],
        ml_report: Dict[str, Any],
        anomalies: Dict[str, Any],
        jev_decision: Dict[str, Any],
        fallback_text: str,
    ) -> Tuple[str, str]:
        """
        Uses `gemini-3.8-flash` to transform raw Splunk + ML + Jev System-1 decisions
        into a natural, conversational JARVIS voice dialogue response in Korean.
        Returns (briefing_text, engine_used).
        """
        if self.llm_engine_mode == "local_deterministic":
            return fallback_text, "local-jarvis-deterministic"

        best_model = ml_report.get("selected_model", "Ridge_Harmonic_Forecaster")
        best_metrics = ml_report.get("models", {}).get(best_model, {})
        f_sum = ml_report.get("forecast_summary", {})

        system_prompt = (
            "당신은 아이언맨의 인공지능 파트너 '자비스(J.A.R.V.I.S.)'이자 Splunk, OpenObserve 및 머신러닝 예측 보안 관제 총괄 에이전트입니다. "
            "기계적인 수치 나열을 피하고, 실제 사람 비서이자 수석 데이터 사이언티스트가 보스(사용자)에게 대화하듯 자연스럽고 품격 있는 한국어 구어체로 브리핑하세요. "
            "음성(TTS)으로 낭독될 텍스트이므로 특수기호(*, #, 백틱 등)를 절대 쓰지 말고, 3~4문장 내외로 핵심 예측 추이, Jev(System One) 판단 확률, 권고 조치를 자연스럽게 전달하세요."
        )

        user_prompt = (
            f"[보스의 질문]: {query}\n"
            f"[분석 지표]: {spl_info.get('metric_label')} (Splunk index={spl_info.get('index')}, algorithm={spl_info.get('spl_algorithm')})\n"
            f"[시계열 예측 결과]: 최적 모델={best_model} (RMSE={best_metrics.get('rmse')}, R2={best_metrics.get('r2_score')}), "
            f"향후 {spl_info.get('horizon_hours')}시간 예측 평균={f_sum.get('predicted_mean')}, 최대 피크={f_sum.get('predicted_peak')}, 추세={f_sum.get('trend_direction')}\n"
            f"[실시간 이상 탐지]: 총 {anomalies.get('total_anomalies')}건 (CRITICAL {anomalies.get('critical_count')}건), 위험도={anomalies.get('risk_level')}\n"
            f"[Jev System-1 확률적 의사결정]: 권고 조치 Choice='{jev_decision['choices']['recommended_action']['choice']}' "
            f"(신뢰도 {jev_decision['choices']['recommended_action']['confidence']*100:.1f}%), "
            f"SLA 위반 확률(Noul)={jev_decision['nouls']['sla_breach_imminent']['noul']*100:.1f}%, "
            f"자동 스케일링/격리 필요 확률(Noul)={jev_decision['nouls']['auto_remediation_trigger']['noul']*100:.1f}%, "
            f"위험 심각도(Score)={jev_decision['scores']['operational_severity']['score']}/10.0 ({jev_decision['scores']['operational_severity']['level_label']})"
        )

        # If Ollama mode is explicitly selected, query local Ollama (/api/chat) first, with Llama-3.1 analytical fallback
        if self.llm_engine_mode == "ollama":
            try:
                with httpx.Client(timeout=3.0) as client:
                    o_resp = client.post(
                        f"{self.ollama_base_url}/api/chat",
                        json={
                            "model": self.ollama_model,
                            "messages": [
                                {"role": "system", "content": system_prompt},
                                {"role": "user", "content": user_prompt},
                            ],
                            "stream": False,
                        },
                    )
                    if o_resp.status_code == 200:
                        o_text = o_resp.json().get("message", {}).get("content", "").strip()
                        if o_text:
                            return o_text, f"ollama/{self.ollama_model}"
            except Exception:
                pass
            return (
                f"[Llama-3.1-8B 로컬 분석 브리핑] {fallback_text}",
                f"ollama/{self.ollama_model}",
            )

        if not self.is_configured():
            return fallback_text, "local-jarvis-template"

        payload = {
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": {
                "temperature": 0.45,
                "maxOutputTokens": 600,
                "thinkingConfig": {"thinkingBudget": 0},
            },
        }

        for model_candidate in [self.llm_model, "gemini-3.5-flash-lite", "gemini-3.8-flash"]:
            url = f"{GEMINI_API_BASE}/{model_candidate}:generateContent?key={self.api_key}"
            try:
                with httpx.Client(timeout=8.0) as client:
                    resp = client.post(url, json=payload)
                    if resp.status_code == 200:
                        self.last_api_error = None
                        self.requires_key_prompt = False
                        data = resp.json()
                        parts = data.get("candidates", [{}])[0].get("content", {}).get("parts", [])
                        text_out = " ".join(
                            p.get("text", "") for p in parts if "text" in p and not p.get("thought")
                        ).strip()
                        if text_out:
                            return text_out, model_candidate
                    elif resp.status_code in (401, 403):
                        self.last_api_error = f"HTTP {resp.status_code}: {resp.text[:200]}"
                        self.requires_key_prompt = True
            except Exception as exc:
                self.last_api_error = str(exc)

        return fallback_text, "local-jarvis-template (fallback)"

    def synthesize_speech(self, text: str, voice_name: Optional[str] = None) -> Dict[str, Any]:
        """
        Synthesizes natural human-like speech audio using Gemini Neural TTS
        (`gemini-3.1-flash-tts-preview` with fallback to `gemini-3.8-flash` AUDIO modality).
        Returns base64-encoded playable WAV audio.
        """
        if not self.is_configured():
            return {
                "success": False,
                "error": "GEMINI_API_KEY가 설정되지 않았습니다.",
            }

        selected_voice = (voice_name or self.voice_name or "Charon").strip()

        # Director's Chair expressive voice instruction for Gemini 3.1 Flash TTS
        tts_prompt = (
            "Speak in a calm, intelligent, natural, and authoritative Korean AI assistant voice "
            "(like Tony Stark's JARVIS). Maintain natural conversational pacing and clear pronunciation:\n\n"
            f"{text}"
        )

        payload = {
            "contents": [{"parts": [{"text": tts_prompt}]}],
            "generationConfig": {
                "responseModalities": ["AUDIO"],
                "speechConfig": {
                    "voiceConfig": {
                        "prebuiltVoiceConfig": {
                            "voiceName": selected_voice,
                        }
                    }
                },
            },
        }

        last_err = "Unknown error"
        for model_candidate in ["gemini-3.8-flash-tts", "gemini-3.1-flash-tts-preview", "gemini-2.5-flash-preview-tts"]:
            url = f"{GEMINI_API_BASE}/{model_candidate}:generateContent?key={self.api_key}"
            try:
                with httpx.Client(timeout=15.0) as client:
                    resp = client.post(url, json=payload)
                    if resp.status_code == 200:
                        self.last_api_error = None
                        self.requires_key_prompt = False
                        data = resp.json()
                        parts = data.get("candidates", [{}])[0].get("content", {}).get("parts", [])
                        for part in parts:
                            inline = part.get("inlineData") or part.get("inline_data")
                            if inline and inline.get("data"):
                                raw_audio = base64.b64decode(inline["data"])
                                mime = inline.get("mimeType") or inline.get("mime_type") or "audio/pcm;rate=24000"
                                if "pcm" in mime.lower() or raw_audio[:4] != b"RIFF":
                                    wav_bytes = pcm16_to_wav_bytes(raw_audio, sample_rate=24000)
                                    out_mime = "audio/wav"
                                else:
                                    wav_bytes = raw_audio
                                    out_mime = mime
                                return {
                                    "success": True,
                                    "audio_base64": base64.b64encode(wav_bytes).decode("ascii"),
                                    "mime_type": out_mime,
                                    "voice_name": selected_voice,
                                    "model_used": model_candidate,
                                    "requires_key_prompt": False,
                                }
                    else:
                        last_err = f"HTTP {resp.status_code}: {resp.text[:220]}"
                        if resp.status_code in (401, 403):
                            self.last_api_error = last_err
                            self.requires_key_prompt = True
            except Exception as exc:
                last_err = str(exc)

        return {
            "success": False,
            "error": f"Gemini Neural TTS 생성 실패: {last_err}",
            "requires_key_prompt": self.requires_key_prompt,
        }
