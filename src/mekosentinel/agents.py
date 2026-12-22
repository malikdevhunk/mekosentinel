from __future__ import annotations

import hashlib
import time
import uuid
from pathlib import Path
from typing import Any

from mekosentinel.meko_client import MekoClient
from mekosentinel.models import ContextHit, DecisionTrace, SecurityAlert

# Meko official token accounting weights (from Meko API docs):
# - 1,000 tokens per knowledge-base chunk
# - 200 tokens per memory
# - 1,000 tokens when past conversations matched
TOKENS_PER_KB_CHUNK = 1000
TOKENS_PER_MEMORY = 200
TOKENS_PER_CONVERSATION_HIT = 1000


def _extract_hits(search_res: dict[str, Any]) -> list[ContextHit]:
    hits: list[ContextHit] = []
    if not isinstance(search_res, dict):
        return hits

    # Meko context_search nests buckets under "results"
    root = search_res.get("results") if isinstance(search_res.get("results"), dict) else search_res

    for bucket_key, source_name in [
        ("memory", "memory"),
        ("memories", "memory"),
        ("knowledge_base", "knowledge_base"),
        ("knowledge", "knowledge_base"),
        ("documents", "knowledge_base"),
        ("conversation", "conversation"),
        ("conversations", "conversation"),
    ]:
        bucket = root.get(bucket_key)
        if isinstance(bucket, dict):
            items = bucket.get("results") or bucket.get("items") or bucket.get("hits") or []
        elif isinstance(bucket, list):
            items = bucket
        else:
            items = []

        for item in items:
            if not isinstance(item, dict):
                continue
            score = item.get("rerank_score")
            if score is None:
                score = item.get("score")
            if score is None:
                score = item.get("similarity") or item.get("relevance_score")
            text = (
                item.get("memory")
                or item.get("chunk_text")
                or item.get("text")
                or item.get("content")
                or item.get("snippet")
                or item.get("summary")
                or item.get("title")
                or str(item)[:220]
            )
            item_id = (
                item.get("memory_id")
                or item.get("id")
                or item.get("chunk_id")
                or item.get("conversation_id")
            )
            hits.append(
                ContextHit(
                    source=source_name,  # type: ignore[arg-type]
                    score=round(float(score), 4) if isinstance(score, (int, float)) else None,
                    snippet=str(text)[:260],
                    item_id=str(item_id) if item_id else None,
                )
            )
    return hits


def _estimate_meko_sent_tokens(search_res: dict[str, Any], hits: list[ContextHit]) -> int:
    # Prefer Meko's own official token_savings calculation when present
    ts = search_res.get("token_savings") if isinstance(search_res, dict) else None
    if isinstance(ts, dict):
        sent = ts.get("tokens_sent") or ts.get("sent_tokens")
        if isinstance(sent, (int, float)) and sent > 0:
            return int(sent)
    kb_hits = sum(1 for h in hits if h.source == "knowledge_base")
    mem_hits = sum(1 for h in hits if h.source == "memory")
    conv_hits = 1 if any(h.source == "conversation" for h in hits) else 0
    return (
        kb_hits * TOKENS_PER_KB_CHUNK
        + mem_hits * TOKENS_PER_MEMORY
        + conv_hits * TOKENS_PER_CONVERSATION_HIT
    )


class IngestAgent:
    """Ingests enterprise fraud runbooks into Meko's shared knowledge base."""

    agent_id = "mekosentinel:ingest-agent"

    def __init__(self, client: MekoClient, datapack_id: str) -> None:
        self.client = client
        self.datapack_id = datapack_id

    async def ingest_runbooks(self, runbooks_dir: Path) -> list[dict[str, Any]]:
        conv = await self.client.create_conversation(
            datapack_id=self.datapack_id,
            agent_id=self.agent_id,
            title="Security Runbook Ingestion",
            metadata={"role": "ingest", "domain": "fraud_ato"},
        )
        conv_id = conv["conversation_id"]
        uploaded: list[dict[str, Any]] = []
        for md_file in sorted(runbooks_dir.glob("*.md")):
            res = await self.client.upload_knowledge_file(
                datapack_id=self.datapack_id,
                conversation_id=conv_id,
                agent_id=self.agent_id,
                path=str(md_file.resolve()),
            )
            uploaded.append({"file": md_file.name, "result": res})
        return uploaded


class TriageAgent:
    """Queries Meko collective memory over MCP and detects context gaps."""

    def __init__(self, client: MekoClient, datapack_id: str) -> None:
        self.client = client
        self.datapack_id = datapack_id

    async def investigate(
        self,
        alert: SecurityAlert,
        *,
        siloed_baseline_tokens: int,
    ) -> tuple[DecisionTrace, str]:
        t0 = time.perf_counter()
        conv = await self.client.create_conversation(
            datapack_id=self.datapack_id,
            agent_id=alert.target_agent,
            title=f"{alert.alert_id}: {alert.title}",
            metadata={
                "alert_id": alert.alert_id,
                "wave": str(alert.wave),
                "channel": alert.channel,
                "region": alert.region,
                "severity": alert.severity,
            },
        )
        conv_id = conv["conversation_id"]

        query = (
            f"Prior attacker indicators or containment for {alert.title}. "
            f"Indicators: {', '.join(alert.indicators)}. Channel: {alert.channel}."
        )
        raw_search = await self.client.context_search(
            datapack_id=self.datapack_id,
            conversation_id=conv_id,
            agent_id=alert.target_agent,
            query=query,
            limit=5,
        )
        hits = _extract_hits(raw_search)
        mem_hits = [h for h in hits if h.source == "memory"]
        # Prior attacker IOC match specifically from collective memory or promoted incident chunks
        prior_incident_hits = [
            h for h in hits
            if "CONFIRMED ATTACKER TTP" in h.snippet
            or (h.source == "memory" and any(ind.lower() in h.snippet.lower() for ind in alert.indicators))
        ]
        indicator_matched = len(prior_incident_hits) > 0
        scores = [h.score for h in hits if h.score is not None]
        top_score = max(scores) if scores else None

        # Meko Context Gap rule:
        # A collective-memory gap exists when no prior confirmed attacker IOC memory/promoted learning matched
        gap_detected = not indicator_matched
        gap_reason = (
            None
            if not gap_detected
            else (
                "Novel attacker infrastructure not yet in collective memory "
                "(0 prior attacker-IOC memories matched; escalating via runbook & publishing learning)."
            )
        )

        # Decision policy grounded strictly in retrieved Meko context + severity
        if indicator_matched and alert.severity in ("critical", "high"):
            verdict = "BLOCK_AND_REVOKE"
            confidence = round(min(0.99, max(0.93, (top_score or 0.95))), 3)
            rationale = (
                f"Cross-agent collective memory hit ({len(prior_incident_hits)} confirmed attacker memories, "
                f"{len(hits)} total context hits, top_score={top_score}). "
                f"Matched prior attacker IOCs ({', '.join(alert.indicators[:2])}); immediate BLOCK_AND_REVOKE."
            )
        elif alert.severity == "critical":
            verdict = "BLOCK_AND_REVOKE"
            confidence = 0.84
            rationale = (
                f"Novel critical ATO pattern (context gap recorded; {len(hits)} runbook chunks retrieved, "
                f"top_score={top_score}). Contained via runbook policy and promoted to collective memory."
            )
        elif alert.severity == "high":
            verdict = "STEP_UP_MFA"
            confidence = 0.79
            rationale = (
                f"Novel high-risk anomaly (context gap recorded; {len(hits)} runbook chunks retrieved, "
                f"top_score={top_score}). Enforced STEP_UP_MFA and published IOCs to shared Meko datapack."
            )
        else:
            verdict = "RATE_LIMIT_AND_MONITOR"
            confidence = 0.72
            rationale = "Baseline rate-limit applied; monitoring for recurrence."

        meko_sent = max(200, _estimate_meko_sent_tokens(raw_search, hits))
        tokens_saved = max(0, siloed_baseline_tokens - meko_sent)
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        # Record structured decision turn into Meko conversation history
        await self.client.add_conversation_message(
            datapack_id=self.datapack_id,
            conversation_id=conv_id,
            agent_id=alert.target_agent,
            user_input=f"[{alert.alert_id}] {alert.summary}",
            agent_output=f"VERDICT={verdict} (conf={confidence}) | {rationale}",
            reasoning=(
                f"context_search returned {len(hits)} hits ({len(mem_hits)} memories, "
                f"top_score={top_score}, prior_ioc_matched={indicator_matched}, gap_detected={gap_detected})"
            ),
            metadata={"verdict": verdict, "alert_id": alert.alert_id, "wave": str(alert.wave)},
        )

        trace = DecisionTrace(
            trace_id=f"trc_{uuid.uuid4().hex[:10]}",
            alert_id=alert.alert_id,
            wave=alert.wave,
            agent_id=alert.target_agent,
            datapack_id=self.datapack_id,
            conversation_id=conv_id,
            query=query,
            context_hits=hits,
            hit_count=len(hits),
            top_score=top_score,
            gap_detected=gap_detected,
            gap_reason=gap_reason,
            verdict=verdict,
            confidence=confidence,
            rationale=rationale,
            tokens_siloed_baseline=siloed_baseline_tokens,
            tokens_meko_sent=meko_sent,
            tokens_saved=tokens_saved,
            latency_ms=latency_ms,
        )
        return trace, conv_id


class ResponseAgent:
    """Writes verified attacker TTPs to collective memory, promotes to KB, and stores SHA-256 artifacts."""

    agent_id = "mekosentinel:response-agent"

    def __init__(self, client: MekoClient, datapack_id: str) -> None:
        self.client = client
        self.datapack_id = datapack_id

    async def learn_and_archive(
        self,
        alert: SecurityAlert,
        trace: DecisionTrace,
        conversation_id: str,
        *,
        promote: bool = True,
    ) -> tuple[DecisionTrace, bool]:
        memory_text = (
            f"CONFIRMED ATTACKER TTP [{alert.alert_id}] ({alert.channel}/{alert.region}): "
            f"{alert.title}. Indicators: {', '.join(alert.indicators)}. "
            f"Observed by {alert.target_agent} on {alert.account_id}. "
            f"Mandatory action: BLOCK_AND_REVOKE across auth, payments, gateway, and mobile agents."
        )
        mem_res = await self.client.memory_add(
            datapack_id=self.datapack_id,
            conversation_id=conversation_id,
            agent_id=self.agent_id,
            text=memory_text,
            metadata={
                "alert_id": alert.alert_id,
                "channel": alert.channel,
                "severity": alert.severity,
                "verdict": trace.verdict,
            },
        )
        memory_id = mem_res.get("memory_id") or mem_res.get("id")
        if not memory_id and isinstance(mem_res.get("results"), list) and mem_res["results"]:
            first = mem_res["results"][0]
            if isinstance(first, dict):
                memory_id = first.get("id") or first.get("memory_id")
        if not memory_id and isinstance(mem_res.get("memories"), list) and mem_res["memories"]:
            memory_id = mem_res["memories"][0].get("memory_id") or mem_res["memories"][0].get("id")

        promoted = False
        if promote and memory_id:
            try:
                await self.client.memory_promote(
                    datapack_id=self.datapack_id,
                    conversation_id=conversation_id,
                    agent_id=self.agent_id,
                    memory_ids=[str(memory_id)],
                )
                promoted = True
            except Exception:
                promoted = False

        # Save tamper-evident forensic report as Meko Artifact and verify SHA-256 round-trip
        forensic_doc = {
            "schema": "mekosentinel.forensic.v1",
            "trace_id": trace.trace_id,
            "alert": alert.model_dump(),
            "verdict": trace.verdict,
            "confidence": trace.confidence,
            "rationale": trace.rationale,
            "learned_memory_id": memory_id,
            "promoted_to_kb": promoted,
        }
        expected_sha, art_res = await self.client.artifact_put_json(
            datapack_id=self.datapack_id,
            conversation_id=conversation_id,
            agent_id=self.agent_id,
            filename=f"forensic_{alert.alert_id.lower()}.json",
            payload=forensic_doc,
        )
        returned_hash = art_res.get("content_hash") or expected_sha
        fetched = await self.client.artifact_get_bytes(
            datapack_id=self.datapack_id,
            conversation_id=conversation_id,
            agent_id=self.agent_id,
            content_hash=returned_hash,
        )
        verified_sha = hashlib.sha256(fetched).hexdigest() == expected_sha

        updated = trace.model_copy(
            update={
                "learned_memory_id": str(memory_id) if memory_id else None,
                "promoted_to_kb": promoted,
                "artifact_hash": str(returned_hash),
            }
        )
        return updated, verified_sha


class AuditAgent:
    """Collects official Meko datapack metrics and builds the 2-minute Decision Trace audit."""

    agent_id = "mekosentinel:audit-agent"

    def __init__(self, client: MekoClient, datapack_id: str) -> None:
        self.client = client
        self.datapack_id = datapack_id

    async def collect_metrics(self) -> dict[str, Any]:
        return await self.client.datapack_metrics(datapack_id=self.datapack_id, days=30)
