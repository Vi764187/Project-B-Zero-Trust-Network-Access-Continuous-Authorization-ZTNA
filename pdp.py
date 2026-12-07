"""
Policy Decision Point (PDP) & Continuous Risk Scoring Engine (Z-FR-02 .. Z-FR-09).
Completely decoupled from the Policy Enforcement Point (PEP).
Evaluates Subject + Device Posture + Resource Sensitivity + Action + Context Signals.
Produces explainable decisions: PERMIT, STEP_UP, or DENY with deterministic reason codes.
"""
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from src.config import settings


@dataclass
class PolicyDecision:
    decision: str  # "PERMIT" | "STEP_UP" | "DENY"
    reason_code: str
    policy_id: str
    risk_score: float
    explanation: str


def compute_context_risk_score(
    device: Optional[Dict[str, Any]],
    network_zone: str,
    session_age_seconds: float,
    reported_anomaly_score: float,
    now: float,
) -> tuple[float, List[str]]:
    """
    Transparent, weighted risk scoring model (0.0 to 100.0).
    Weights:
      - Unregistered or non-compliant device: +45
      - Stale posture telemetry (> max_posture_age_seconds): +25
      - Untrusted/external network zone: +20
      - Session age > 300s: +10
      - Behavioral/request anomaly signal (0..1 scaled * 30): up to +30
    """
    score = 0.0
    factors: List[str] = []

    if not device or not device.get("is_registered"):
        score += 50.0
        factors.append("unregistered_device(+50)")
    else:
        if not (
            device.get("os_patched")
            and device.get("disk_encrypted")
            and device.get("edr_healthy")
        ):
            score += 45.0
            factors.append("non_compliant_posture(+45)")
        if (now - float(device.get("last_assessed_at", 0))) > settings.max_posture_age_seconds:
            score += 25.0
            factors.append("stale_device_posture(+25)")

    if network_zone not in {"campus_vpn", "lab_wired"}:
        score += 20.0
        factors.append(f"untrusted_network_{network_zone}(+20)")

    if session_age_seconds > 300:
        score += 10.0
        factors.append("aged_session(+10)")

    anomaly_contrib = max(0.0, min(1.0, reported_anomaly_score)) * 30.0
    if anomaly_contrib > 0:
        score += anomaly_contrib
        factors.append(f"anomaly_signal(+{anomaly_contrib:.1f})")

    return min(100.0, round(score, 2)), factors


def evaluate_access_request(
    subject: Optional[Dict[str, Any]],
    device: Optional[Dict[str, Any]],
    resource: Optional[Dict[str, Any]],
    action: str,
    context: Optional[Dict[str, Any]],
    matching_policies: List[Dict[str, Any]],
) -> PolicyDecision:
    now = time.time()

    # Fail-closed / Default Deny checks (Z-FR-05, Z-FR-06)
    if not subject or not subject.get("is_active"):
        return PolicyDecision(
            "DENY", "SUBJECT_INVALID_OR_INACTIVE", "DEFAULT_DENY", 100.0,
            "Subject identity missing or disabled."
        )

    if not resource:
        return PolicyDecision(
            "DENY", "RESOURCE_UNKNOWN", "DEFAULT_DENY", 100.0,
            "Requested resource does not exist in catalogue."
        )

    required_context_keys = {"network_zone", "session_age_seconds", "anomaly_score"}
    if not context or not required_context_keys.issubset(context.keys()):
        return PolicyDecision(
            "DENY", "MISSING_CONTEXT_FAIL_CLOSED", "DEFAULT_DENY", 100.0,
            "Required contextual telemetry missing; fail-closed default deny triggered."
        )

    if not matching_policies:
        return PolicyDecision(
            "DENY",
            "NO_MATCHING_POLICY_DEFAULT_DENY",
            "DEFAULT_DENY",
            100.0,
            f"No policy permits action '{action}' on '{resource['sensitivity']}' resource.",
        )

    risk_score, risk_factors = compute_context_risk_score(
        device=device,
        network_zone=str(context["network_zone"]),
        session_age_seconds=float(context["session_age_seconds"]),
        reported_anomaly_score=float(context["anomaly_score"]),
        now=now,
    )

    policy = matching_policies[0]
    pid = policy["policy_id"]

    # 1. Role check
    if subject["role"] not in policy["allowed_roles"]:
        return PolicyDecision(
            "DENY",
            "INSUFFICIENT_ROLE_PRIVILEGE",
            pid,
            risk_score,
            f"Role '{subject['role']}' is not authorized for '{action}' on '{resource['resource_id']}'.",
        )

    # 2. Network zone segmentation check
    if context["network_zone"] not in policy["allowed_networks"]:
        return PolicyDecision(
            "DENY",
            "NETWORK_SEGMENT_DENIED",
            pid,
            risk_score,
            f"Network zone '{context['network_zone']}' disallowed by policy {pid}.",
        )

    # 3. Device compliance & ownership check
    if policy["require_compliant_device"]:
        if not device or device.get("owner_user_id") != subject["user_id"]:
            return PolicyDecision(
                "DENY",
                "UNMANAGED_OR_UNOWNED_DEVICE",
                pid,
                risk_score,
                "Device is unregistered or not bound to the authenticated user.",
            )
        is_compliant = (
            device.get("is_registered")
            and device.get("os_patched")
            and device.get("disk_encrypted")
            and device.get("edr_healthy")
        )
        if not is_compliant:
            return PolicyDecision(
                "DENY",
                "DEVICE_POSTURE_NON_COMPLIANT",
                pid,
                risk_score,
                "Device failed compliance posture checks (OS patch/disk encryption/EDR).",
            )
        if (now - float(device.get("last_assessed_at", 0))) > settings.max_posture_age_seconds:
            return PolicyDecision(
                "DENY",
                "DEVICE_POSTURE_STALE",
                pid,
                risk_score,
                "Device posture attestation exceeded maximum freshness window.",
            )

    # 4. Continuous risk threshold check (Z-FR-07)
    if risk_score > float(policy["max_risk_score"]):
        return PolicyDecision(
            "DENY",
            "RISK_SCORE_EXCEEDED_MAX",
            pid,
            risk_score,
            f"Risk score {risk_score} exceeded hard limit {policy['max_risk_score']} ({risk_factors}).",
        )

    # 5. Step-up authentication check (either policy requires MFA or elevated risk requires step-up)
    needs_mfa = bool(policy["require_mfa"]) or (
        risk_score >= float(policy["step_up_threshold"])
    )
    if needs_mfa and not bool(subject.get("mfa_verified")):
        return PolicyDecision(
            "STEP_UP",
            "STEP_UP_MFA_REQUIRED",
            pid,
            risk_score,
            f"Step-up MFA required (risk={risk_score}, factors={risk_factors}).",
        )

    return PolicyDecision(
        "PERMIT",
        "POLICY_CONDITIONS_SATISFIED",
        pid,
        risk_score,
        f"Access permitted under {pid} (risk={risk_score}).",
    )
