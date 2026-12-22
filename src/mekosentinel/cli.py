from __future__ import annotations

import argparse
import asyncio
import json
import uuid
from pathlib import Path

import uvicorn

from mekosentinel.benchmark import run_live_benchmark, save_benchmark_report
from mekosentinel.meko_client import MekoClient


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="mekosentinel",
        description="MekoSentinel: Collective-Memory Multi-Agent Fraud & ATO Defense on Meko",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    b = sub.add_parser("benchmark", help="Run the live 12-alert multi-agent benchmark against Meko")
    b.add_argument("--datapack", default=f"mekosentinel-bench-{uuid.uuid4().hex[:6]}")
    b.add_argument("--output", default="benchmarks/latest_benchmark.json")
    b.add_argument("--cleanup", action="store_true", help="Delete the benchmark datapack after completion")

    s = sub.add_parser("serve", help="Start the FastAPI Decision Trace & Metrics Dashboard")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8787)

    sub.add_parser("status", help="Check live Meko MCP & REST connectivity")

    args = parser.parse_args()

    if args.command == "status":
        async def _status() -> None:
            async with MekoClient() as client:
                h = await client.health()
                dps = await client.list_datapacks()
                tools = await client.mcp_list_tools()
                print(json.dumps({"meko_health": h, "datapacks": len(dps), "mcp_tools": len(tools)}, indent=2))
        asyncio.run(_status())
    elif args.command == "benchmark":
        summary = asyncio.run(
            run_live_benchmark(datapack_name=args.datapack, cleanup=args.cleanup)
        )
        out_path = Path(args.output)
        save_benchmark_report(summary, out_path)
        print(
            f"Datapack: {summary.datapack_name} ({summary.datapack_id})\n"
            f"Alerts: {summary.total_alerts} (W1={summary.wave1_novel_alerts}, W2={summary.wave2_recurrence_alerts})\n"
            f"Wave 1 Gaps Detected: {summary.wave1_gaps_detected}/{summary.wave1_novel_alerts}\n"
            f"Wave 2 Cross-Agent Recall: {summary.wave2_gaps_closed}/{summary.wave2_recurrence_alerts} "
            f"({summary.cross_agent_recall_rate_pct}%)\n"
            f"Token Savings: {summary.tokens_saved_total:,} / {summary.siloed_total_tokens:,} "
            f"({summary.token_savings_pct}% saved)\n"
            f"Latency: avg={summary.avg_latency_ms}ms, p95={summary.p95_latency_ms}ms\n"
            f"Memories Created: {summary.memories_created} | Promoted to KB: {summary.memories_promoted}\n"
            f"Forensic Artifacts Verified (SHA-256): {summary.artifacts_verified_sha256}/{summary.artifacts_stored}\n"
            f"Saved report -> {out_path}"
        )
    elif args.command == "serve":
        uvicorn.run("mekosentinel.server:app", host=args.host, port=args.port, reload=False)


if __name__ == "__main__":
    main()
