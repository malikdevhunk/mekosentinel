from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse

from mekosentinel.benchmark import run_live_benchmark, save_benchmark_report
from mekosentinel.meko_client import MekoClient

REPORT_PATH = Path(__file__).resolve().parents[2] / "benchmarks" / "latest_benchmark.json"

app = FastAPI(
    title="MekoSentinel — Collective-Memory Fraud & ATO Defense",
    version="1.0.0",
    description="Multi-agent collective-memory fraud defense powered by Meko Context Engine (YugabyteDB).",
)


@app.get("/api/health")
async def api_health() -> dict[str, Any]:
    async with MekoClient() as client:
        meko_health = await client.health()
        datapacks = await client.list_datapacks()
    return {"status": "ok", "meko": meko_health, "datapack_count": len(datapacks)}


@app.get("/api/benchmark/latest")
async def api_latest_benchmark() -> dict[str, Any]:
    if not REPORT_PATH.exists():
        raise HTTPException(status_code=404, detail="No benchmark run yet. POST /api/benchmark/run")
    return json.loads(REPORT_PATH.read_text(encoding="utf-8"))


@app.post("/api/benchmark/run")
async def api_run_benchmark() -> dict[str, Any]:
    dp_name = f"mekosentinel-live-{uuid.uuid4().hex[:6]}"
    summary = await run_live_benchmark(datapack_name=dp_name, cleanup=False)
    save_benchmark_report(summary, REPORT_PATH)
    return summary.model_dump()


@app.get("/", response_class=HTMLResponse)
async def dashboard() -> str:
    data: dict[str, Any] | None = None
    if REPORT_PATH.exists():
        data = json.loads(REPORT_PATH.read_text(encoding="utf-8"))

    rows_html = ""
    if data:
        for t in data.get("traces", []):
            badge = "GAP" if t["gap_detected"] else "RECALL"
            badge_bg = "#fef3c7;color:#92400e" if t["gap_detected"] else "#dcfce7;color:#166534"
            rows_html += (
                f"<tr>"
                f"<td><strong>{t['alert_id']}</strong> (W{t['wave']})</td>"
                f"<td><code>{t['agent_id']}</code></td>"
                f"<td><span style='padding:2px 8px;border-radius:999px;font-size:12px;font-weight:600;background:{badge_bg}'>{badge}</span></td>"
                f"<td>{t['hit_count']} hits / top={t['top_score']}</td>"
                f"<td><strong>{t['verdict']}</strong> ({t['confidence']})</td>"
                f"<td>{t['tokens_meko_sent']:,} vs {t['tokens_siloed_baseline']:,}</td>"
                f"<td>{t['latency_ms']} ms</td>"
                f"</tr>"
            )

    summary_cards = ""
    if data:
        summary_cards = f"""
        <div class="grid">
          <div class="card"><div class="label">Cross-Agent Recall (Wave 2)</div><div class="val">{data['cross_agent_recall_rate_pct']}%</div><div class="sub">{data['wave2_gaps_closed']}/{data['wave2_recurrence_alerts']} gaps closed</div></div>
          <div class="card"><div class="label">Token Savings vs Siloed</div><div class="val">{data['token_savings_pct']}%</div><div class="sub">{data['tokens_saved_total']:,} tokens saved</div></div>
          <div class="card"><div class="label">Median / Avg Latency</div><div class="val">{data['avg_latency_ms']} ms</div><div class="sub">p95: {data['p95_latency_ms']} ms (live Meko MCP)</div></div>
          <div class="card"><div class="label">Forensic Artifacts Verified</div><div class="val">{data['artifacts_verified_sha256']}/{data['artifacts_stored']}</div><div class="sub">{data['memories_promoted']} memories promoted to KB</div></div>
        </div>
        """
    else:
        summary_cards = "<p>No benchmark cached yet. Run <code>mekosentinel benchmark</code> or click Run Live Benchmark.</p>"

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>MekoSentinel · Collective-Memory Fraud Defense</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; margin: 0; background: #f8fafc; color: #0f172a; }}
  .wrap {{ max-width: 1120px; margin: 0 auto; padding: 32px 20px; }}
  h1 {{ margin: 0 0 6px; font-size: 28px; }}
  .subhead {{ color: #475569; margin-bottom: 24px; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 16px; margin-bottom: 28px; }}
  .card {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 18px; box-shadow: 0 1px 2px rgba(15,23,42,.04); }}
  .label {{ font-size: 12px; text-transform: uppercase; letter-spacing: .05em; color: #64748b; font-weight: 600; }}
  .val {{ font-size: 30px; font-weight: 700; margin: 6px 0 4px; color: #0f172a; }}
  .sub {{ font-size: 13px; color: #475569; }}
  table {{ width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #e2e8f0; border-radius: 12px; overflow: hidden; font-size: 14px; }}
  th, td {{ padding: 11px 12px; border-bottom: 1px solid #f1f5f9; text-align: left; }}
  th {{ background: #f1f5f9; font-weight: 600; color: #334155; font-size: 12px; text-transform: uppercase; }}
  code {{ background: #f1f5f9; padding: 2px 6px; border-radius: 6px; font-size: 12px; }}
  footer {{ margin-top: 28px; color: #64748b; font-size: 13px; }}
  a {{ color: #2563eb; text-decoration: none; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>MekoSentinel</h1>
  <div class="subhead">Collective-Memory Multi-Agent Fraud &amp; Account-Takeover Defense powered by <strong>Meko Context Engine (YugabyteDB)</strong> · ContextCon 2027</div>
  {summary_cards}
  <h2>Decision Traces (Show Your Work)</h2>
  <table>
    <thead><tr><th>Alert</th><th>Agent</th><th>State</th><th>Meko Retrieval</th><th>Verdict</th><th>Tokens (Meko vs Silo)</th><th>Latency</th></tr></thead>
    <tbody>{rows_html}</tbody>
  </table>
  <footer>Designed, developed &amp; built by <a href="https://saddammalik.com" target="_blank">Saddam Malik</a> · Built in Python 3.13 over Meko MCP (/mcp) &amp; REST (/api/v1).</footer>
</div>
</body>
</html>
"""
