from fastapi.testclient import TestClient

from mekosentinel.server import app


def test_dashboard_and_api_endpoints():
    client = TestClient(app)

    r_health = client.get("/api/health")
    assert r_health.status_code == 200
    body = r_health.json()
    assert body["status"] == "ok"
    assert body["datapack_count"] >= 1

    r_bench = client.get("/api/benchmark/latest")
    assert r_bench.status_code == 200
    data = r_bench.json()
    assert data["cross_agent_recall_rate_pct"] == 100.0
    assert data["artifacts_verified_sha256"] == 12

    r_html = client.get("/")
    assert r_html.status_code == 200
    assert "MekoSentinel" in r_html.text
    assert "Saddam Malik" in r_html.text
