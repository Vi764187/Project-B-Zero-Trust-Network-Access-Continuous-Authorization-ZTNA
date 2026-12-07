"""
Explainable Decision Logger (Z-FR-09, Z-FR-10).
Logs policy ID, evaluated context signals, risk score, outcome, and reason code without secrets.
"""
import json
import os
from datetime import datetime, timezone
from typing import Any, Dict, List


class DecisionLogger:
    def __init__(self, log_path: str):
        self.log_path = log_path
        parent = os.path.dirname(log_path)
        if parent:
            os.makedirs(parent, exist_ok=True)

    def log_decision(
        self,
        actor: str,
        device_id: str,
        resource_id: str,
        action: str,
        policy_id: str,
        decision: str,
        reason_code: str,
        risk_score: float,
        context_summary: Dict[str, Any],
    ) -> Dict[str, Any]:
        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "actor": actor,
            "device_id": device_id,
            "resource_id": resource_id,
            "action": action,
            "policy_id": policy_id,
            "decision": decision,
            "reason_code": reason_code,
            "risk_score": risk_score,
            "context": context_summary,
        }
        with open(self.log_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record) + "\n")
        return record

    def read_logs(self, limit: int = 100) -> List[Dict[str, Any]]:
        if not os.path.exists(self.log_path):
            return []
        with open(self.log_path, "r", encoding="utf-8") as fh:
            lines = fh.readlines()
        return [json.loads(line) for line in lines[-limit:]]
