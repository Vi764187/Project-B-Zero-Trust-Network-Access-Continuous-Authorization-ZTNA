"""
SQLite Persistence for Identity Provider (IdP), Device Registry/Posture,
Resource Sensitivity Catalogue, and Dynamic Policies.
"""
import json
import sqlite3
import time
from typing import Any, Dict, List, Optional


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    user_id TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('student', 'researcher', 'admin')),
    department TEXT NOT NULL,
    mfa_enrolled INTEGER NOT NULL DEFAULT 1,
    is_active INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS devices (
    device_id TEXT PRIMARY KEY,
    owner_user_id TEXT NOT NULL,
    is_registered INTEGER NOT NULL DEFAULT 1,
    os_patched INTEGER NOT NULL DEFAULT 1,
    disk_encrypted INTEGER NOT NULL DEFAULT 1,
    edr_healthy INTEGER NOT NULL DEFAULT 1,
    last_assessed_at REAL NOT NULL,
    FOREIGN KEY(owner_user_id) REFERENCES users(user_id)
);

CREATE TABLE IF NOT EXISTS resources (
    resource_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    sensitivity TEXT NOT NULL CHECK(sensitivity IN ('public', 'internal', 'confidential', 'restricted')),
    data_payload TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS policies (
    policy_id TEXT PRIMARY KEY,
    description TEXT NOT NULL,
    resource_sensitivity TEXT NOT NULL,
    action TEXT NOT NULL,
    allowed_roles_json TEXT NOT NULL,
    require_mfa INTEGER NOT NULL,
    require_compliant_device INTEGER NOT NULL,
    max_risk_score REAL NOT NULL,
    step_up_threshold REAL NOT NULL,
    allowed_networks_json TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS revoked_tokens (
    jti TEXT PRIMARY KEY,
    revoked_at REAL NOT NULL
);
"""


class ZTNADatabase:
    def __init__(self, db_path: str):
        self.db_path = db_path
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(SCHEMA_SQL)

    def upsert_user(
        self,
        user_id: str,
        password_hash: str,
        role: str,
        department: str,
        mfa_enrolled: bool = True,
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO users (user_id, password_hash, role, department, mfa_enrolled, is_active)
                VALUES (?, ?, ?, ?, ?, 1)
                ON CONFLICT(user_id) DO UPDATE SET
                    password_hash=excluded.password_hash,
                    role=excluded.role,
                    department=excluded.department
                """,
                (user_id, password_hash, role, department, 1 if mfa_enrolled else 0),
            )

    def get_user(self, user_id: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM users WHERE user_id = ?", (user_id,)
            ).fetchone()
            return dict(row) if row else None

    def upsert_device(
        self,
        device_id: str,
        owner_user_id: str,
        is_registered: bool = True,
        os_patched: bool = True,
        disk_encrypted: bool = True,
        edr_healthy: bool = True,
        last_assessed_at: Optional[float] = None,
    ) -> None:
        ts = last_assessed_at if last_assessed_at is not None else time.time()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO devices (device_id, owner_user_id, is_registered, os_patched, disk_encrypted, edr_healthy, last_assessed_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(device_id) DO UPDATE SET
                    owner_user_id=excluded.owner_user_id,
                    is_registered=excluded.is_registered,
                    os_patched=excluded.os_patched,
                    disk_encrypted=excluded.disk_encrypted,
                    edr_healthy=excluded.edr_healthy,
                    last_assessed_at=excluded.last_assessed_at
                """,
                (
                    device_id,
                    owner_user_id,
                    1 if is_registered else 0,
                    1 if os_patched else 0,
                    1 if disk_encrypted else 0,
                    1 if edr_healthy else 0,
                    ts,
                ),
            )

    def get_device(self, device_id: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM devices WHERE device_id = ?", (device_id,)
            ).fetchone()
            return dict(row) if row else None

    def upsert_resource(
        self, resource_id: str, name: str, sensitivity: str, data_payload: str
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO resources (resource_id, name, sensitivity, data_payload)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(resource_id) DO UPDATE SET
                    name=excluded.name,
                    sensitivity=excluded.sensitivity,
                    data_payload=excluded.data_payload
                """,
                (resource_id, name, sensitivity, data_payload),
            )

    def get_resource(self, resource_id: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM resources WHERE resource_id = ?", (resource_id,)
            ).fetchone()
            return dict(row) if row else None

    def upsert_policy(self, policy: Dict[str, Any]) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO policies (
                    policy_id, description, resource_sensitivity, action,
                    allowed_roles_json, require_mfa, require_compliant_device,
                    max_risk_score, step_up_threshold, allowed_networks_json, enabled
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(policy_id) DO UPDATE SET
                    description=excluded.description,
                    resource_sensitivity=excluded.resource_sensitivity,
                    action=excluded.action,
                    allowed_roles_json=excluded.allowed_roles_json,
                    require_mfa=excluded.require_mfa,
                    require_compliant_device=excluded.require_compliant_device,
                    max_risk_score=excluded.max_risk_score,
                    step_up_threshold=excluded.step_up_threshold,
                    allowed_networks_json=excluded.allowed_networks_json,
                    enabled=excluded.enabled
                """,
                (
                    policy["policy_id"],
                    policy["description"],
                    policy["resource_sensitivity"],
                    policy["action"],
                    json.dumps(policy["allowed_roles"]),
                    1 if policy["require_mfa"] else 0,
                    1 if policy["require_compliant_device"] else 0,
                    float(policy["max_risk_score"]),
                    float(policy["step_up_threshold"]),
                    json.dumps(policy["allowed_networks"]),
                    1 if policy.get("enabled", True) else 0,
                ),
            )

    def get_matching_policies(
        self, sensitivity: str, action: str
    ) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM policies
                WHERE resource_sensitivity = ? AND action = ? AND enabled = 1
                """,
                (sensitivity, action),
            ).fetchall()
            results = []
            for r in rows:
                d = dict(r)
                d["allowed_roles"] = json.loads(d["allowed_roles_json"])
                d["allowed_networks"] = json.loads(d["allowed_networks_json"])
                results.append(d)
            return results

    def revoke_token(self, jti: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO revoked_tokens (jti, revoked_at) VALUES (?, ?)",
                (jti, time.time()),
            )

    def is_token_revoked(self, jti: str) -> bool:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM revoked_tokens WHERE jti = ?", (jti,)
            ).fetchone()
            return row is not None
