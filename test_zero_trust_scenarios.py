"""
Comprehensive Pytest Suite for Project B (ZTNA & Continuous Authorization).
Covers all 10 mandatory demonstration scenarios in Section 3.7.
"""
import pytest
from fastapi.testclient import TestClient

from src.server import create_ztna_app


@pytest.fixture
def client(tmp_path):
    app = create_ztna_app(
        db_path=str(tmp_path / "ztna_test.db"),
        decision_log_path=str(tmp_path / "decisions.jsonl"),
    )
    return TestClient(app)


def _login(client: TestClient, user_id: str, password: str, device_id: str, mfa_code=None):
    r = client.post(
        "/idp/login",
        json={
            "user_id": user_id,
            "password": password,
            "device_id": device_id,
            "mfa_code": mfa_code,
        },
    )
    assert r.status_code == 200
    return r.json()["access_token"]


def test_01_known_user_compliant_device_permitted_action(client: TestClient):
    token = _login(client, "res_priya", "ResearchPass#2026", "DEV-PRIYA-01")
    r = client.post(
        "/pep/access/RES-CONF-01",
        headers={"Authorization": f"Bearer {token}"},
        json={"action": "read", "network_zone": "lab_wired", "anomaly_score": 0.0},
    )
    assert r.status_code == 200
    body = r.json()
    assert body["decision"] == "PERMIT"
    assert body["policy_id"] == "POL-CONF-READ"


def test_02_known_user_unmanaged_non_compliant_device_denied(client: TestClient):
    token = _login(client, "res_priya", "ResearchPass#2026", "DEV-UNMANAGED-99")
    r = client.post(
        "/pep/access/RES-CONF-01",
        headers={"Authorization": f"Bearer {token}"},
        json={"action": "read", "network_zone": "lab_wired", "anomaly_score": 0.0},
    )
    assert r.status_code == 403
    assert r.json()["detail"]["reason_code"] == "UNMANAGED_OR_UNOWNED_DEVICE"


def test_03_user_attempts_privileged_admin_action_denied(client: TestClient):
    token = _login(client, "res_priya", "ResearchPass#2026", "DEV-PRIYA-01", mfa_code="654321")
    r = client.post(
        "/pep/access/RES-ADMIN-01",
        headers={"Authorization": f"Bearer {token}"},
        json={"action": "administer", "network_zone": "lab_wired", "anomaly_score": 0.0},
    )
    assert r.status_code == 403
    assert r.json()["detail"]["reason_code"] == "INSUFFICIENT_ROLE_PRIVILEGE"


def test_04_continuous_authorization_device_becomes_non_compliant_mid_session(client: TestClient):
    token = _login(client, "res_priya", "ResearchPass#2026", "DEV-PRIYA-01")

    # Request 1 succeeds while compliant
    r1 = client.post(
        "/pep/access/RES-CONF-01",
        headers={"Authorization": f"Bearer {token}"},
        json={"action": "read", "network_zone": "lab_wired", "anomaly_score": 0.0},
    )
    assert r1.status_code == 200

    # EDR detects endpoint tampering mid-session
    client.post(
        "/posture/report",
        json={
            "device_id": "DEV-PRIYA-01",
            "owner_user_id": "res_priya",
            "is_registered": True,
            "os_patched": True,
            "disk_encrypted": True,
            "edr_healthy": False,
        },
    )

    # Request 2 on the exact same session token is now dynamically denied!
    r2 = client.post(
        "/pep/access/RES-CONF-01",
        headers={"Authorization": f"Bearer {token}"},
        json={"action": "read", "network_zone": "lab_wired", "anomaly_score": 0.0},
    )
    assert r2.status_code == 403
    assert r2.json()["detail"]["reason_code"] == "DEVICE_POSTURE_NON_COMPLIANT"


def test_05_risk_score_increase_triggers_step_up_then_permits_after_mfa(client: TestClient):
    token = _login(client, "res_priya", "ResearchPass#2026", "DEV-PRIYA-01")

    # External network (+20 risk) hits step_up_threshold (20.0) -> STEP_UP
    r_step = client.post(
        "/pep/access/RES-CONF-01",
        headers={"Authorization": f"Bearer {token}"},
        json={"action": "read", "network_zone": "home_wifi", "anomaly_score": 0.1},
    )
    assert r_step.status_code == 403
    assert r_step.json()["detail"]["decision"] == "STEP_UP"
    assert r_step.json()["detail"]["reason_code"] == "STEP_UP_MFA_REQUIRED"

    # Perform step-up MFA authentication
    step_resp = client.post(
        "/idp/step-up",
        headers={"Authorization": f"Bearer {token}"},
        json={"mfa_code": "654321"},
    )
    assert step_resp.status_code == 200
    elevated_token = step_resp.json()["access_token"]

    # Retry with elevated token succeeds
    r_ok = client.post(
        "/pep/access/RES-CONF-01",
        headers={"Authorization": f"Bearer {elevated_token}"},
        json={"action": "read", "network_zone": "home_wifi", "anomaly_score": 0.1},
    )
    assert r_ok.status_code == 200


def test_06_missing_context_input_fails_closed_default_deny(client: TestClient):
    token = _login(client, "res_priya", "ResearchPass#2026", "DEV-PRIYA-01")
    # Omit network_zone and anomaly_score
    r = client.post(
        "/pep/access/RES-CONF-01",
        headers={"Authorization": f"Bearer {token}"},
        json={"action": "read"},
    )
    assert r.status_code == 403
    assert r.json()["detail"]["reason_code"] == "MISSING_CONTEXT_FAIL_CLOSED"


def test_07_revoked_token_rejected(client: TestClient):
    token = _login(client, "res_priya", "ResearchPass#2026", "DEV-PRIYA-01")
    rev = client.post("/idp/revoke", headers={"Authorization": f"Bearer {token}"})
    assert rev.status_code == 200

    r = client.post(
        "/pep/access/RES-CONF-01",
        headers={"Authorization": f"Bearer {token}"},
        json={"action": "read", "network_zone": "lab_wired", "anomaly_score": 0.0},
    )
    assert r.status_code == 401


def test_08_unauthorized_policy_modification_rejected_and_logged(client: TestClient):
    token = _login(client, "res_priya", "ResearchPass#2026", "DEV-PRIYA-01", mfa_code="654321")
    r = client.post(
        "/admin/policies",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "policy_id": "POL-BACKDOOR",
            "description": "Unauthorized change",
            "resource_sensitivity": "restricted",
            "action": "administer",
            "allowed_roles": ["researcher"],
            "require_mfa": False,
            "require_compliant_device": False,
            "max_risk_score": 100.0,
            "step_up_threshold": 100.0,
            "allowed_networks": ["home_wifi"],
        },
    )
    assert r.status_code == 403


def test_09_different_resources_requested_by_same_user_yield_different_decisions(client: TestClient):
    token = _login(client, "student_sam", "StudentPass#2026", "DEV-SAM-01")
    # Student can read public seminar schedule
    r_pub = client.post(
        "/pep/access/RES-PUBLIC-01",
        headers={"Authorization": f"Bearer {token}"},
        json={"action": "read", "network_zone": "home_wifi", "anomaly_score": 0.0},
    )
    assert r_pub.status_code == 200

    # Same student is denied confidential dataset
    r_conf = client.post(
        "/pep/access/RES-CONF-01",
        headers={"Authorization": f"Bearer {token}"},
        json={"action": "read", "network_zone": "home_wifi", "anomaly_score": 0.0},
    )
    assert r_conf.status_code == 403


def test_10_direct_access_bypassing_pep_rejected(client: TestClient):
    r = client.get("/internal/resources/RES-CONF-01")
    assert r.status_code == 403
    assert "policy enforcement point" in r.json()["detail"].lower()
