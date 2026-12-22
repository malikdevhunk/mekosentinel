import uuid
import pytest

from mekosentinel.benchmark import run_live_benchmark


@pytest.mark.asyncio
async def test_full_multi_agent_collective_memory_benchmark():
    dp_name = f"pytest-e2e-{uuid.uuid4().hex[:8]}"
    summary = await run_live_benchmark(datapack_name=dp_name, cleanup=True)

    assert summary.total_alerts == 12
    assert summary.wave1_novel_alerts == 6
    assert summary.wave2_recurrence_alerts == 6
    # All 6 Wave 2 cross-agent pivots must recall Wave 1 collective memory
    assert summary.wave2_gaps_closed == 6
    assert summary.cross_agent_recall_rate_pct == 100.0
    # Real token savings must exceed 70% both locally and in Meko's official metrics
    assert summary.token_savings_pct >= 75.0
    assert summary.meko_official_metrics["context_efficiency"]["saved_pct"] >= 70
    # All Wave 1 memories promoted and all 12 SHA-256 forensic artifacts verified
    assert summary.memories_created == 12
    assert summary.memories_promoted == 6
    assert summary.artifacts_stored == 12
    assert summary.artifacts_verified_sha256 == 12
