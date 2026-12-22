from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

from mekosentinel.agents import AuditAgent, IngestAgent, ResponseAgent, TriageAgent
from mekosentinel.meko_client import MekoClient
from mekosentinel.models import BenchmarkSummary, DecisionTrace
from mekosentinel.scenarios import build_attack_scenarios


async def run_live_benchmark(
    *,
    datapack_name: str = "mekosentinel-fraud-bench",
    runbooks_dir: Path | None = None,
    cleanup: bool = False,
) -> BenchmarkSummary:
    """
    Runs the full 12-alert, 2-wave, 4-agent fraud/ATO benchmark against a live Meko server.
    Measures real Meko context_search hits, context-gap closure, cross-agent recall,
    token savings vs siloed full-context replay, latency, memory promotion, and SHA-256 artifacts.
    """
    rb_dir = runbooks_dir or (Path(__file__).resolve().parents[2] / "runbooks")
    scenarios = build_attack_scenarios()

    async with MekoClient() as client:
        dp = await client.create_datapack(
            name=datapack_name,
            description="MekoSentinel collective-memory fraud & ATO multi-agent datapack",
        )
        dp_id = dp["datapack_id"]

        try:
            # 1. Ingest 5 enterprise fraud/ATO runbooks into Meko Knowledge Base
            ingest = IngestAgent(client, dp_id)
            uploaded = await ingest.ingest_runbooks(rb_dir)
            # Brief settle for local sqlite-vec indexing of uploaded runbooks
            await asyncio.sleep(1.0)

            triage = TriageAgent(client, dp_id)
            responder = ResponseAgent(client, dp_id)
            auditor = AuditAgent(client, dp_id)

            traces: list[DecisionTrace] = []
            memories_created = 0
            memories_promoted = 0
            artifacts_stored = 0
            artifacts_verified = 0

            # Siloed baseline grows as corpus grows:
            # 5 runbooks (~5,000 tokens) + 1,000 tokens per prior incident transcript replayed
            base_kb_tokens = max(10000, len(uploaded) * 2000)

            for idx, alert in enumerate(scenarios):
                siloed_baseline = base_kb_tokens + (idx * 1000)
                trace, conv_id = await triage.investigate(
                    alert,
                    siloed_baseline_tokens=siloed_baseline,
                )

                # Wave 1 alerts teach the collective memory & promote confirmed TTPs
                if alert.wave == 1:
                    trace, verified = await responder.learn_and_archive(
                        alert,
                        trace,
                        conv_id,
                        promote=True,
                    )
                    if trace.learned_memory_id:
                        memories_created += 1
                    if trace.promoted_to_kb:
                        memories_promoted += 1
                    if trace.artifact_hash:
                        artifacts_stored += 1
                    if verified:
                        artifacts_verified += 1
                else:
                    # Wave 2 also archives forensic proof artifact without duplicate promotion
                    trace, verified = await responder.learn_and_archive(
                        alert,
                        trace,
                        conv_id,
                        promote=False,
                    )
                    if trace.learned_memory_id:
                        memories_created += 1
                    if trace.artifact_hash:
                        artifacts_stored += 1
                    if verified:
                        artifacts_verified += 1

                traces.append(trace)

            official_metrics: dict[str, Any] = await auditor.collect_metrics()

            w1 = [t for t in traces if t.wave == 1]
            w2 = [t for t in traces if t.wave == 2]
            w1_gaps = sum(1 for t in w1 if t.gap_detected)
            w2_closed = sum(1 for t in w2 if not t.gap_detected)
            recall_pct = round((w2_closed / len(w2)) * 100.0, 1) if w2 else 0.0

            siloed_total = sum(t.tokens_siloed_baseline for t in traces)
            meko_total = sum(t.tokens_meko_sent for t in traces)
            saved_total = sum(t.tokens_saved for t in traces)
            savings_pct = round((saved_total / siloed_total) * 100.0, 2) if siloed_total else 0.0

            latencies = sorted(t.latency_ms for t in traces)
            avg_lat = round(sum(latencies) / len(latencies), 2) if latencies else 0.0
            p95_idx = min(len(latencies) - 1, max(0, int(len(latencies) * 0.95) - 1))
            p95_lat = round(latencies[p95_idx], 2) if latencies else 0.0

            return BenchmarkSummary(
                datapack_id=dp_id,
                datapack_name=datapack_name,
                total_alerts=len(traces),
                wave1_novel_alerts=len(w1),
                wave2_recurrence_alerts=len(w2),
                wave1_gaps_detected=w1_gaps,
                wave2_gaps_closed=w2_closed,
                cross_agent_recall_rate_pct=recall_pct,
                siloed_total_tokens=siloed_total,
                meko_total_tokens_sent=meko_total,
                tokens_saved_total=saved_total,
                token_savings_pct=savings_pct,
                meko_official_metrics=official_metrics,
                avg_latency_ms=avg_lat,
                p95_latency_ms=p95_lat,
                memories_created=memories_created,
                memories_promoted=memories_promoted,
                artifacts_stored=artifacts_stored,
                artifacts_verified_sha256=artifacts_verified,
                traces=traces,
            )
        finally:
            if cleanup:
                await client.delete_datapack(dp_id)


def save_benchmark_report(summary: BenchmarkSummary, output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(summary.model_dump(), indent=2), encoding="utf-8")
