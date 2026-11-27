"""
SQLite Persistent State, Telemetry & Audit Store (WAL Mode) for OpenJarvis Sentinel v3.0.
Persists across server restarts:
1. `conversation_turns` — Privacy-aware multi-turn voice dialogue history
2. `execution_traces` — OpenJarvis Primitive 5 learning traces (latency, RMSE, MAE, anomalies)
3. `soar_audit_log` — Autonomous & manual SOAR defense playbook executions and rollback states
4. `ingested_logs` — Real-time parsed 5-tier security logs (pfSense, IPS, Sguild, auth.log, Nginx)
5. `jev_feedback` — Analyst True-Positive / False-Positive feedback for online RLCD Brier Score calibration
"""

from __future__ import annotations

import contextlib
import datetime
import json
import sqlite3
import threading
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional


DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent.parent / "data" / "openjarvis_sentinel.db"


class SentinelStateStore:
    """Thread-safe SQLite WAL persistence layer for OpenJarvis + Splunk + OpenObserve + Jev."""

    def __init__(self, db_path: str | Path = DEFAULT_DB_PATH) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_schema()

    @contextlib.contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS conversation_turns (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    turn_id TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    role TEXT NOT NULL,
                    text TEXT NOT NULL,
                    metadata_json TEXT NOT NULL DEFAULT '{}'
                );

                CREATE TABLE IF NOT EXISTS execution_traces (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    trace_id TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    query TEXT NOT NULL,
                    intent_type TEXT NOT NULL,
                    spl_query TEXT NOT NULL,
                    selected_ml_model TEXT NOT NULL,
                    forecast_rmse REAL NOT NULL,
                    forecast_mae REAL NOT NULL,
                    anomalies_detected INTEGER NOT NULL,
                    latency_ms REAL NOT NULL,
                    splunk_mode TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS soar_audit_log (
                    execution_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    action_code TEXT NOT NULL,
                    title TEXT NOT NULL,
                    target_ip TEXT NOT NULL,
                    target_tier TEXT NOT NULL,
                    status TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    rolled_back_at TEXT
                );

                CREATE TABLE IF NOT EXISTS ingested_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    tier_id TEXT NOT NULL,
                    splunk_index TEXT NOT NULL,
                    sourcetype TEXT NOT NULL,
                    openobserve_stream TEXT NOT NULL,
                    src_ip TEXT,
                    dst_ip TEXT,
                    dst_port INTEGER,
                    action TEXT,
                    severity TEXT NOT NULL,
                    mitre_technique TEXT,
                    raw_log TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS jev_feedback (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    trace_id TEXT NOT NULL,
                    metric TEXT NOT NULL,
                    predicted_prob REAL NOT NULL,
                    actual_outcome INTEGER NOT NULL,
                    brier_error REAL NOT NULL,
                    analyst_note TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_ingested_tier_ts ON ingested_logs(tier_id, timestamp);
                CREATE INDEX IF NOT EXISTS idx_ingested_src_ip ON ingested_logs(src_ip);
                CREATE INDEX IF NOT EXISTS idx_traces_ts ON execution_traces(timestamp);
                """
            )

    def save_turn(self, turn: Dict[str, Any]) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO conversation_turns (turn_id, timestamp, role, text, metadata_json)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    turn["id"],
                    turn["timestamp"],
                    turn["role"],
                    turn["text"],
                    json.dumps(turn.get("metadata", {}), ensure_ascii=False),
                ),
            )

    def load_recent_turns(self, limit: int = 30) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT turn_id, timestamp, role, text, metadata_json
                FROM conversation_turns
                ORDER BY seq DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        result = []
        for r in reversed(rows):
            result.append(
                {
                    "id": r["turn_id"],
                    "timestamp": r["timestamp"],
                    "role": r["role"],
                    "text": r["text"],
                    "metadata": json.loads(r["metadata_json"] or "{}"),
                }
            )
        return result

    def clear_turns(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM conversation_turns")

    def save_trace(self, trace_dict: Dict[str, Any]) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO execution_traces (
                    trace_id, timestamp, query, intent_type, spl_query,
                    selected_ml_model, forecast_rmse, forecast_mae,
                    anomalies_detected, latency_ms, splunk_mode
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    trace_dict["trace_id"],
                    trace_dict["timestamp"],
                    trace_dict["query"],
                    trace_dict["intent_type"],
                    trace_dict["spl_query"],
                    trace_dict["selected_ml_model"],
                    float(trace_dict["forecast_rmse"]),
                    float(trace_dict["forecast_mae"]),
                    int(trace_dict["anomalies_detected"]),
                    float(trace_dict["latency_ms"]),
                    trace_dict["splunk_mode"],
                ),
            )

    def load_recent_traces(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT trace_id, timestamp, query, intent_type, spl_query,
                       selected_ml_model, forecast_rmse, forecast_mae,
                       anomalies_detected, latency_ms, splunk_mode
                FROM execution_traces
                ORDER BY seq DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [dict(r) for r in reversed(rows)]

    def save_soar_execution(self, record: Dict[str, Any]) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO soar_audit_log (
                    execution_id, timestamp, action_code, title, target_ip,
                    target_tier, status, payload_json, rolled_back_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record["execution_id"],
                    record["timestamp"],
                    record["action_code"],
                    record["title"],
                    record["target_ip"],
                    record["target_tier"],
                    record["status"],
                    json.dumps(record, ensure_ascii=False),
                    record.get("rolled_back_at"),
                ),
            )

    def load_soar_history(self, limit: int = 30) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT payload_json FROM soar_audit_log
                ORDER BY timestamp DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [json.loads(r["payload_json"]) for r in rows]

    def get_soar_execution(self, execution_id: str) -> Optional[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT payload_json FROM soar_audit_log WHERE execution_id = ?",
                (execution_id,),
            ).fetchone()
        return json.loads(row["payload_json"]) if row else None

    def save_ingested_logs(self, events: List[Dict[str, Any]]) -> int:
        if not events:
            return 0
        with self._lock, self._connect() as conn:
            conn.executemany(
                """
                INSERT INTO ingested_logs (
                    timestamp, tier_id, splunk_index, sourcetype, openobserve_stream,
                    src_ip, dst_ip, dst_port, action, severity, mitre_technique, raw_log
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        e["timestamp"],
                        e["tier_id"],
                        e["splunk_index"],
                        e["sourcetype"],
                        e["openobserve_stream"],
                        e.get("src_ip"),
                        e.get("dst_ip"),
                        e.get("dst_port"),
                        e.get("action"),
                        e["severity"],
                        e.get("mitre_technique"),
                        e["raw_log"],
                    )
                    for e in events
                ],
            )
        return len(events)

    def load_recent_ingested_logs(self, limit: int = 50, tier_id: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            if tier_id:
                rows = conn.execute(
                    "SELECT * FROM ingested_logs WHERE tier_id = ? ORDER BY id DESC LIMIT ?",
                    (tier_id, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM ingested_logs ORDER BY id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [dict(r) for r in rows]

    def get_ingested_tier_counts(self) -> Dict[str, Any]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT tier_id, splunk_index, COUNT(*) AS total,
                       SUM(CASE WHEN severity = 'CRITICAL' THEN 1 ELSE 0 END) AS criticals
                FROM ingested_logs
                GROUP BY tier_id, splunk_index
                """
            ).fetchall()
            top_ips = conn.execute(
                """
                SELECT src_ip, COUNT(*) AS hits, COUNT(DISTINCT tier_id) AS touched_tiers
                FROM ingested_logs
                WHERE src_ip IS NOT NULL AND src_ip != ''
                GROUP BY src_ip
                ORDER BY touched_tiers DESC, hits DESC
                LIMIT 5
                """
            ).fetchall()
        return {
            "by_tier": [dict(r) for r in rows],
            "top_attackers": [dict(r) for r in top_ips],
            "total_ingested": sum(int(r["total"]) for r in rows),
        }

    def save_jev_feedback(
        self,
        trace_id: str,
        metric: str,
        predicted_prob: float,
        actual_outcome: int,
        analyst_note: str = "",
    ) -> Dict[str, Any]:
        ts = datetime.datetime.now(datetime.timezone.utc).isoformat()
        brier = round((float(predicted_prob) - float(actual_outcome)) ** 2, 5)
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO jev_feedback (timestamp, trace_id, metric, predicted_prob, actual_outcome, brier_error, analyst_note)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (ts, trace_id, metric, float(predicted_prob), int(actual_outcome), brier, analyst_note),
            )
        return self.get_jev_calibration_stats()

    def get_jev_calibration_stats(self) -> Dict[str, Any]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT predicted_prob, actual_outcome, brier_error FROM jev_feedback ORDER BY id DESC LIMIT 200"
            ).fetchall()
        if not rows:
            return {
                "feedback_count": 0,
                "brier_score": 0.0,
                "calibration_logit_shift": 0.0,
                "true_positive_rate": None,
                "status": "Prior RLCD Baseline (No analyst overrides yet)",
            }
        n = len(rows)
        brier_score = sum(float(r["brier_error"]) for r in rows) / n
        mean_pred = sum(float(r["predicted_prob"]) for r in rows) / n
        mean_actual = sum(float(r["actual_outcome"]) for r in rows) / n
        logit_shift = max(-0.85, min(0.85, (mean_actual - mean_pred) * 1.4))
        return {
            "feedback_count": n,
            "brier_score": round(brier_score, 4),
            "mean_predicted_prob": round(mean_pred, 4),
            "empirical_positive_rate": round(mean_actual, 4),
            "calibration_logit_shift": round(logit_shift, 4),
            "status": f"Online RLCD Calibrated (n={n}, Brier={brier_score:.4f})",
        }

    def get_db_stats(self) -> Dict[str, Any]:
        with self._lock, self._connect() as conn:
            counts = {}
            for tbl in ("conversation_turns", "execution_traces", "soar_audit_log", "ingested_logs", "jev_feedback"):
                counts[tbl] = int(conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0])
        return {
            "db_path": str(self.db_path),
            "wal_enabled": True,
            "table_counts": counts,
        }
