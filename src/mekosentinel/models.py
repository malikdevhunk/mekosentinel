from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal
from pydantic import BaseModel, Field


class SecurityAlert(BaseModel):
    alert_id: str
    wave: int = Field(ge=1, description="Attack wave (1 = novel, 2+ = cross-agent recurrence)")
    channel: Literal["auth", "payments", "api_gateway", "mobile_sdk"]
    title: str
    summary: str
    indicators: list[str]
    target_agent: str
    account_id: str
    region: str
    severity: Literal["low", "medium", "high", "critical"]


class ContextHit(BaseModel):
    source: Literal["memory", "knowledge_base", "conversation"]
    score: float | None = None
    snippet: str
    item_id: str | None = None


class DecisionTrace(BaseModel):
    trace_id: str
    alert_id: str
    wave: int
    agent_id: str
    datapack_id: str
    conversation_id: str
    query: str
    context_hits: list[ContextHit]
    hit_count: int
    top_score: float | None
    gap_detected: bool
    gap_reason: str | None = None
    verdict: Literal["BLOCK_AND_REVOKE", "STEP_UP_MFA", "RATE_LIMIT_AND_MONITOR", "ESCALATE_NOVEL"]
    confidence: float
    rationale: str
    learned_memory_id: str | None = None
    promoted_to_kb: bool = False
    artifact_hash: str | None = None
    tokens_siloed_baseline: int
    tokens_meko_sent: int
    tokens_saved: int
    latency_ms: float
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class BenchmarkSummary(BaseModel):
    datapack_id: str
    datapack_name: str
    total_alerts: int
    wave1_novel_alerts: int
    wave2_recurrence_alerts: int
    wave1_gaps_detected: int
    wave2_gaps_closed: int
    cross_agent_recall_rate_pct: float
    siloed_total_tokens: int
    meko_total_tokens_sent: int
    tokens_saved_total: int
    token_savings_pct: float
    meko_official_metrics: dict[str, Any]
    avg_latency_ms: float
    p95_latency_ms: float
    memories_created: int
    memories_promoted: int
    artifacts_stored: int
    artifacts_verified_sha256: int
    traces: list[DecisionTrace]
