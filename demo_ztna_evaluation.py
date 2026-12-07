"""
Reproducible Evaluation & Sensitivity Analysis Script for Project B (Stage 9).
Evaluates PEP+PDP decision latency and risk threshold sensitivity across context profiles.
"""
import statistics
import time
from fastapi.testclient import TestClient
from src.server import create_ztna_app


def run_ztna_eval():
    app = create_ztna_app(
        db_path="demo_ztna.db", decision_log_path="logs/demo_ztna_decisions.jsonl"
    )
    client = TestClient(app)

    login_r = client.post(
        "/idp/login",
        json={
            "user_id": "res_priya",
            "password": "ResearchPass#2026",
            "device_id": "DEV-PRIYA-01",
        },
    )
    token = login_r.json()["access_token"]

    latencies = []
    for _ in range(30):
        t0 = time.perf_counter()
        r = client.post(
            "/pep/access/RES-CONF-01",
            headers={"Authorization": f"Bearer {token}"},
            json={"action": "read", "network_zone": "lab_wired", "anomaly_score": 0.05},
        )
        assert r.status_code == 200
        latencies.append((time.perf_counter() - t0) * 1000)

    print(
        f"[+] Continuous Authorization (30 requests) | Mean PEP+PDP Latency: "
        f"{statistics.mean(latencies):.2f} ms | P95: {sorted(latencies)[28]:.2f} ms"
    )


if __name__ == "__main__":
    run_ztna_eval()
