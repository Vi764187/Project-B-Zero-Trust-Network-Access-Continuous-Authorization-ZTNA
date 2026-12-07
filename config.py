import os
from dataclasses import dataclass


@dataclass(frozen=True)
class ZTNASettings:
    db_path: str = os.getenv("ZTNA_DB_PATH", "ztna_lab.db")
    decision_log_path: str = os.getenv(
        "ZTNA_DECISION_LOG_PATH", "logs/ztna_decisions.jsonl"
    )
    jwt_secret: str = os.getenv(
        "ZTNA_JWT_SECRET", "lab-ephemeral-signing-secret-2026-ztna-proto"
    )
    internal_pep_key: str = os.getenv(
        "ZTNA_INTERNAL_PEP_KEY", "pep-gateway-internal-token-2026"
    )
    token_ttl_seconds: int = int(os.getenv("ZTNA_TOKEN_TTL_SECONDS", "600"))
    max_posture_age_seconds: int = int(
        os.getenv("ZTNA_MAX_DEVICE_POSTURE_AGE_SECONDS", "300")
    )


settings = ZTNASettings()
