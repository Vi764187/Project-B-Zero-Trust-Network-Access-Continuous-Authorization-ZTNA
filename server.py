"""
Zero Trust Gateway Service:
- Identity Provider endpoints (/idp/login, /idp/step-up, /idp/revoke)
- Device Posture Telemetry Agent endpoint (/posture/report)
- Policy Decision Point internal endpoint (/pdp/evaluate)
- Policy Enforcement Point Gateway (/pep/access/{resource_id})
- Protected Internal Resource Micro-Service (/internal/resources/{resource_id})
  (Enforces PEP origin header so direct bypass attempts fail closed - Scenario 10)
- Authenticated & Audited Administrative Policy Endpoint (/admin/policies)
"""
import time
from typing import Any, Dict, Optional

import jwt
from fastapi import FastAPI, Header, HTTPException, status
from pydantic import BaseModel

from src.audit_logger import DecisionLogger
from src.config import settings
from src.database import ZTNADatabase
from src.idp import (
    decode_and_verify_token,
    hash_password,
    issue_access_token,
    verify_password,
)
from src.pdp import evaluate_access_request


class LoginRequest(BaseModel):
    user_id: str
    password: str
    device_id: str
    mfa_code: Optional[str] = None


class StepUpRequest(BaseModel):
    mfa_code: str


class PostureReportRequest(BaseModel):
    device_id: str
    owner_user_id: str
    is_registered: bool = True
    os_patched: bool = True
    disk_encrypted: bool = True
    edr_healthy: bool = True


class ResourceAccessRequest(BaseModel):
    action: str
    network_zone: Optional[str] = None
    anomaly_score: Optional[float] = None
    write_payload: Optional[str] = None


class PolicyUpdateRequest(BaseModel):
    policy_id: str
    description: str
    resource_sensitivity: str
    action: str
    allowed_roles: list[str]
    require_mfa: bool
    require_compliant_device: bool
    max_risk_score: float
    step_up_threshold: float
    allowed_networks: list[str]
    enabled: bool = True


def seed_default_environment(db: ZTNADatabase) -> None:
    db.upsert_user("student_sam", hash_password("StudentPass#2026"), "student", "CS")
    db.upsert_user("res_priya", hash_password("ResearchPass#2026"), "researcher", "AI-Sec")
    db.upsert_user("admin_raj", hash_password("AdminPass#2026!!"), "admin", "SecOps")

    db.upsert_device("DEV-PRIYA-01", "res_priya", True, True, True, True)
    db.upsert_device("DEV-SAM-01", "student_sam", True, True, True, True)
    db.upsert_device("DEV-UNMANAGED-99", "res_priya", False, False, False, False)

    db.upsert_resource(
        "RES-PUBLIC-01",
        "University_Seminar_Schedule.txt",
        "public",
        "Seminar: Zero Trust Architectures - Friday 10:00 AM",
    )
    db.upsert_resource(
        "RES-CONF-01",
        "Malware_Telemetry_Dataset_2026.json",
        "confidential",
        '{"samples": 4200, "family": "ransomware-sim", "hash_prefix": "9f82c1"}',
    )
    db.upsert_resource(
        "RES-ADMIN-01",
        "Root_CA_Rotation_Runbook.md",
        "restricted",
        "RESTRICTED RUNBOOK: Offline HSM quorum required.",
    )

    # Policies
    db.upsert_policy(
        {
            "policy_id": "POL-PUBLIC-READ",
            "description": "Authenticated users on registered devices can read public resources",
            "resource_sensitivity": "public",
            "action": "read",
            "allowed_roles": ["student", "researcher", "admin"],
            "require_mfa": False,
            "require_compliant_device": False,
            "max_risk_score": 75.0,
            "step_up_threshold": 45.0,
            "allowed_networks": ["campus_vpn", "lab_wired", "home_wifi"],
        }
    )
    db.upsert_policy(
        {
            "policy_id": "POL-CONF-READ",
            "description": "Researchers/Admins read confidential datasets with compliant device & low risk",
            "resource_sensitivity": "confidential",
            "action": "read",
            "allowed_roles": ["researcher", "admin"],
            "require_mfa": False,
            "require_compliant_device": True,
            "max_risk_score": 50.0,
            "step_up_threshold": 20.0,
            "allowed_networks": ["campus_vpn", "lab_wired", "home_wifi"],
        }
    )
    db.upsert_policy(
        {
            "policy_id": "POL-RESTRICTED-ADMIN",
            "description": "Only Admins with MFA on compliant lab/VPN device can administer restricted assets",
            "resource_sensitivity": "restricted",
            "action": "administer",
            "allowed_roles": ["admin"],
            "require_mfa": True,
            "require_compliant_device": True,
            "max_risk_score": 25.0,
            "step_up_threshold": 15.0,
            "allowed_networks": ["campus_vpn", "lab_wired"],
        }
    )


def create_ztna_app(
    db_path: Optional[str] = None, decision_log_path: Optional[str] = None
) -> FastAPI:
    app = FastAPI(
        title="ZTNA - Zero Trust Network Access & Continuous Authorization",
        version="1.0.0",
    )
    db = ZTNADatabase(db_path or settings.db_path)
    logger = DecisionLogger(decision_log_path or settings.decision_log_path)
    seed_default_environment(db)

    def _extract_token(authorization: Optional[str]) -> Dict[str, Any]:
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(status_code=401, detail="Missing bearer token.")
        token = authorization.split(" ", 1)[1]
        try:
            claims = decode_and_verify_token(token)
        except jwt.PyJWTError:
            raise HTTPException(status_code=401, detail="Invalid or expired token.")
        if db.is_token_revoked(claims["jti"]):
            raise HTTPException(status_code=401, detail="Token has been revoked.")
        return claims

    # --- 1. Identity Provider (IdP) ---
    @app.post("/idp/login")
    def idp_login(req: LoginRequest) -> Dict[str, Any]:
        user = db.get_user(req.user_id)
        if not user or not user["is_active"] or not verify_password(user["password_hash"], req.password):
            raise HTTPException(status_code=401, detail="Invalid credentials.")

        # Lab TOTP simulation: code "654321" satisfies MFA
        mfa_ok = req.mfa_code == "654321"
        token = issue_access_token(
            user_id=user["user_id"],
            role=user["role"],
            department=user["department"],
            device_id=req.device_id,
            mfa_verified=mfa_ok,
        )
        return {
            "access_token": token,
            "token_type": "bearer",
            "mfa_verified": mfa_ok,
            "expires_in": settings.token_ttl_seconds,
        }

    @app.post("/idp/step-up")
    def idp_step_up(
        req: StepUpRequest, authorization: Optional[str] = Header(default=None)
    ) -> Dict[str, Any]:
        claims = _extract_token(authorization)
        if req.mfa_code != "654321":
            raise HTTPException(status_code=401, detail="Step-up MFA verification failed.")
        # Revoke old low-assurance token and issue elevated MFA token
        db.revoke_token(claims["jti"])
        elevated_token = issue_access_token(
            user_id=claims["sub"],
            role=claims["role"],
            department=claims["dept"],
            device_id=claims["device_id"],
            mfa_verified=True,
        )
        return {"access_token": elevated_token, "mfa_verified": True}

    @app.post("/idp/revoke")
    def idp_revoke(authorization: Optional[str] = Header(default=None)) -> Dict[str, str]:
        claims = _extract_token(authorization)
        db.revoke_token(claims["jti"])
        return {"status": "revoked", "jti": claims["jti"]}

    # --- 2. Device Posture Telemetry Agent ---
    @app.post("/posture/report")
    def report_device_posture(req: PostureReportRequest) -> Dict[str, str]:
        db.upsert_device(
            device_id=req.device_id,
            owner_user_id=req.owner_user_id,
            is_registered=req.is_registered,
            os_patched=req.os_patched,
            disk_encrypted=req.disk_encrypted,
            edr_healthy=req.edr_healthy,
            last_assessed_at=time.time(),
        )
        return {"status": "posture_updated", "device_id": req.device_id}

    # --- 3. Policy Enforcement Point (PEP) Gateway ---
    @app.post("/pep/access/{resource_id}")
    def pep_enforce_access(
        resource_id: str,
        req: ResourceAccessRequest,
        authorization: Optional[str] = Header(default=None),
    ) -> Dict[str, Any]:
        claims = _extract_token(authorization)
        user = db.get_user(claims["sub"])
        device = db.get_device(claims["device_id"])
        resource = db.get_resource(resource_id)

        subject_ctx = None
        if user:
            subject_ctx = {
                "user_id": user["user_id"],
                "role": user["role"],
                "department": user["department"],
                "is_active": bool(user["is_active"]),
                "mfa_verified": bool(claims.get("mfa", False)),
            }

        # Build context dictionary (omitting missing signals so PDP fails closed if incomplete)
        context: Dict[str, Any] = {
            "session_age_seconds": max(0.0, time.time() - float(claims["iat"])),
        }
        if req.network_zone is not None:
            context["network_zone"] = req.network_zone
        if req.anomaly_score is not None:
            context["anomaly_score"] = req.anomaly_score

        policies = (
            db.get_matching_policies(resource["sensitivity"], req.action)
            if resource
            else []
        )

        # Invoke decoupled Policy Decision Point (PDP)
        decision = evaluate_access_request(
            subject=subject_ctx,
            device=device,
            resource=resource,
            action=req.action,
            context=context,
            matching_policies=policies,
        )

        logger.log_decision(
            actor=claims["sub"],
            device_id=claims["device_id"],
            resource_id=resource_id,
            action=req.action,
            policy_id=decision.policy_id,
            decision=decision.decision,
            reason_code=decision.reason_code,
            risk_score=decision.risk_score,
            context_summary=context,
        )

        if decision.decision == "STEP_UP":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={
                    "decision": "STEP_UP",
                    "reason_code": decision.reason_code,
                    "risk_score": decision.risk_score,
                    "explanation": decision.explanation,
                },
            )

        if decision.decision != "PERMIT":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={
                    "decision": "DENY",
                    "reason_code": decision.reason_code,
                    "risk_score": decision.risk_score,
                    "explanation": decision.explanation,
                },
            )

        # Forward to segmented protected resource service
        return _serve_internal_resource(
            resource_id=resource_id,
            pep_assertion=settings.internal_pep_key,
            decision=decision,
        )

    # --- 4. Protected Resource Endpoint (Rejects Direct Bypass - Scenario 10) ---
    def _serve_internal_resource(
        resource_id: str, pep_assertion: Optional[str], decision: Any = None
    ) -> Dict[str, Any]:
        if pep_assertion != settings.internal_pep_key:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Direct resource access blocked: request must traverse Policy Enforcement Point.",
            )
        res = db.get_resource(resource_id)
        if not res:
            raise HTTPException(status_code=404, detail="Resource not found.")
        return {
            "decision": "PERMIT",
            "policy_id": decision.policy_id if decision else "INTERNAL",
            "reason_code": decision.reason_code if decision else "PERMITTED",
            "risk_score": decision.risk_score if decision else 0.0,
            "resource": {
                "resource_id": res["resource_id"],
                "name": res["name"],
                "sensitivity": res["sensitivity"],
                "data": res["data_payload"],
            },
        }

    @app.get("/internal/resources/{resource_id}")
    def direct_resource_endpoint(
        resource_id: str, x_pep_assertion: Optional[str] = Header(default=None)
    ) -> Dict[str, Any]:
        return _serve_internal_resource(resource_id, x_pep_assertion)

    # --- 5. Administrative Policy Management (Z-FR-10) ---
    @app.post("/admin/policies")
    def update_policy(
        req: PolicyUpdateRequest, authorization: Optional[str] = Header(default=None)
    ) -> Dict[str, Any]:
        claims = _extract_token(authorization)
        if claims.get("role") != "admin" or not claims.get("mfa"):
            logger.log_decision(
                actor=claims["sub"],
                device_id=claims["device_id"],
                resource_id=f"policy:{req.policy_id}",
                action="modify_policy",
                policy_id="POL-ADMIN-GOVERNANCE",
                decision="DENY",
                reason_code="UNAUTHORIZED_POLICY_MODIFICATION",
                risk_score=90.0,
                context_summary={"mfa": claims.get("mfa")},
            )
            raise HTTPException(
                status_code=403,
                detail="Admin role with verified MFA required to modify policies.",
            )

        db.upsert_policy(req.model_dump())
        logger.log_decision(
            actor=claims["sub"],
            device_id=claims["device_id"],
            resource_id=f"policy:{req.policy_id}",
            action="modify_policy",
            policy_id="POL-ADMIN-GOVERNANCE",
            decision="PERMIT",
            reason_code="POLICY_UPDATED_BY_ADMIN",
            risk_score=0.0,
            context_summary={"mfa": True},
        )
        return {"status": "policy_updated", "policy_id": req.policy_id}

    @app.get("/admin/decisions")
    def get_decision_logs(
        authorization: Optional[str] = Header(default=None),
    ) -> Dict[str, Any]:
        claims = _extract_token(authorization)
        if claims.get("role") != "admin":
            raise HTTPException(status_code=403, detail="Admin role required.")
        return {"decisions": logger.read_logs(limit=100)}

    app.state.db = db
    app.state.logger = logger
    return app


app = create_ztna_app()
