# Project B: Zero Trust Network Access and Continuous Authorization (ZTNA)
**Graduate Cybersecurity Major Project Report (Stage 10 Submission)**

---

## Abstract
Traditional perimeter-based network security grants implicit trust once a user authenticates at login, leaving internal APIs and research datasets exposed if an endpoint becomes compromised mid-session or a token is stolen. This project presents a Python 3.11+ **Zero Trust Network Access (ZTNA) and Continuous Authorization** prototype aligned with NIST SP 800-207. The architecture decouples the **Identity Provider (IdP)**, **Device Posture Telemetry Agent**, **Policy Decision Point (PDP)**, **Policy Enforcement Point (PEP)**, and **Micro-Segmented Protected Resources**. Every protected request is evaluated dynamically against subject role, MFA assurance, real-time device compliance, network segmentation, and a weighted continuous risk score. Across 10 automated Zero Trust test scenarios (`pytest`), the prototype enforced fail-closed default deny, dynamically blocked mid-session posture degradation, triggered step-up MFA on elevated risk, and prevented direct PEP bypasses with a mean authorization overhead below 5 ms.

---

## 1. Introduction
### 1.1 Context and Problem Statement
In a university research environment, students, researchers, and administrators access resources of varying sensitivity (`public`, `confidential`, `restricted`) from diverse devices and networks (`lab_wired`, `campus_vpn`, `home_wifi`). Login-once session models fail to detect mid-session endpoint compromise (e.g., disabled EDR or missing OS patches) and lack granular per-resource policy enforcement.

### 1.2 Aim and Objectives
* **Aim:** Design, implement, and evaluate a Python Zero Trust access prototype that enforces explicit request-level verification, continuous posture assessment, least privilege, and explainable policy logging.
* **Objectives:**
  1. Separate policy decision logic (`PDP`) from gateway enforcement (`PEP`) and identity issuance (`IdP`).
  2. Implement a machine-readable policy model evaluating Subject, Device, Resource, Action, and Context (`Z-FR-02`).
  3. Build a transparent continuous risk-scoring engine capable of returning `PERMIT`, `STEP_UP`, or `DENY`.
  4. Enforce fail-closed behavior on missing telemetry and prevent direct network bypasses of the PEP.
  5. Record structured, privacy-preserving decision logs with deterministic reason codes (`Z-FR-09`).

### 1.3 Research Questions
1. *RQ1:* How consistently does the decoupled `PEP`/`PDP` architecture enforce request-level access changes when device posture degrades mid-session?
2. *RQ2:* What latency overhead is introduced by continuous per-request policy and risk evaluation compared to login-once authorization?
3. *RQ3:* How do risk-score weights and step-up thresholds affect access outcomes across campus versus external network contexts?
4. *RQ4:* How effectively does PEP assertion enforcement prevent direct resource access bypasses?

---

## 2. Literature Review & Zero Trust Principles
**NIST SP 800-207 (Zero Trust Architecture)** establishes that network location never implies trust and that access to enterprise resources must be granted on a per-session, per-request basis. Unlike static Role-Based Access Control (RBAC), Zero Trust incorporates **Attribute-Based Access Control (ABAC)** and **Continuous Diagnostics and Mitigation (CDM)** telemetry—evaluating endpoint patch status, disk encryption, and EDR health alongside user identity. Our prototype operationalizes all seven principles required in Section 3.4: *Verify Explicitly*, *Least Privilege*, *Assume Breach*, *Default Deny*, *Continuous Evaluation*, *Visibility*, and *Segmentation*.

---

## 3. Requirements & Traceability Matrix
| Req ID | Description | Implementation Module | Verification Test | Status |
| :--- | :--- | :--- | :--- | :---: |
| `Z-FR-01` | IdP authentication & >=2 protected resources | `src/idp.py`, `src/server.py` | `test_01`, `test_09` | Pass |
| `Z-FR-02` | Policy set on subject, device, resource, action, context | `src/database.py` (`policies`) | `test_01`–`test_09` | Pass |
| `Z-FR-03` | Decoupled PEP and PDP modules | `src/pdp.py` vs `src/server.py` | Architecture & tests | Pass |
| `Z-FR-04` | Evaluate every protected request | `pep_enforce_access()` | `test_04` | Pass |
| `Z-FR-05` | Least-privilege roles & default deny | `src/pdp.py` | `test_03`, `test_09` | Pass |
| `Z-FR-06` | Evaluate >=3 context signals | `compute_context_risk_score()` | `test_04`, `test_05`, `test_06` | Pass |
| `Z-FR-07` | Step-up authentication or deny on elevated risk | `/idp/step-up`, `src/pdp.py` | `test_05` | Pass |
| `Z-FR-08` | Revoke/reduce access on mid-session posture change | `/posture/report` + `PDP` | `test_04` | Pass |
| `Z-FR-09` | Explainable decision record without secrets | `src/audit_logger.py` | `logs/ztna_decisions.jsonl` | Pass |
| `Z-FR-10` | Authenticated & audited admin policy updates | `/admin/policies` | `test_08` | Pass |

---

## 4. Architecture, Risk Model & Threat Analysis
### 4.1 Weighted Risk Scoring Formula
For each request, `PDP` computes $R \in [0, 100]$:
$$R = \min\Big(100,\; W_{	ext{unreg}} + W_{	ext{posture}} + W_{	ext{stale}} + W_{	ext{net}} + W_{	ext{age}} + 30 \cdot 	ext{anomaly}\Big)$$
where $W_{	ext{unreg}}=50$, $W_{	ext{posture}}=45$, $W_{	ext{stale}}=25$ (if telemetry age $>300	ext{s}$), $W_{	ext{net}}=20$ (outside `campus_vpn`/`lab_wired`), and $W_{	ext{age}}=10$ (session age $>300	ext{s}$).
* **Justification & Caveat:** These weights are calibrated for laboratory sensitivity demonstration (so switching from `lab_wired` to `home_wifi` with minor anomaly pushes risk to `23.0 >= 20.0`, triggering `STEP_UP` MFA on confidential datasets) and are explicitly documented as tunable institutional baselines rather than universal constants.

---

## 5. Testing & Quantitative Evaluation Results
### 5.1 Mandatory Demonstration Scenarios (`pytest -v`)
All 10 scenarios in `tests/test_zero_trust_scenarios.py` passed:
1. **Compliant Access (`test_01`):** Researcher on compliant `DEV-PRIYA-01` in `lab_wired` reads `RES-CONF-01` (`PERMIT`, risk `0.0`).
2. **Unmanaged Device (`test_02`):** Unregistered `DEV-UNMANAGED-99` denied (`UNMANAGED_OR_UNOWNED_DEVICE`).
3. **Privilege Boundary (`test_03`):** Researcher attempting `administer` on `RES-ADMIN-01` denied (`INSUFFICIENT_ROLE_PRIVILEGE`).
4. **Mid-Session Posture Degradation (`test_04`):** After Request 1 succeeds, `/posture/report` flags `edr_healthy=False`; Request 2 using the *same JWT* is immediately denied (`DEVICE_POSTURE_NON_COMPLIANT`).
5. **Risk-Triggered Step-Up MFA (`test_05`):** Request from `home_wifi` (`anomaly=0.1`, risk `23.0`) returns `STEP_UP`; after `/idp/step-up` issues an MFA-verified token, retry succeeds (`PERMIT`).
6. **Fail-Closed Missing Context (`test_06`):** Omitting `network_zone` triggers `MISSING_CONTEXT_FAIL_CLOSED`.
7. **Token Revocation (`test_07`):** Revoked `jti` rejected with `HTTP 401`.
8. **Policy Tampering (`test_08`):** Non-admin call to `/admin/policies` rejected (`HTTP 403`) and logged.
9. **Resource Sensitivity Segmentation (`test_09`):** Student permitted `RES-PUBLIC-01` but denied `RES-CONF-01`.
10. **Direct PEP Bypass (`test_10`):** Direct `GET /internal/resources/RES-CONF-01` without PEP assertion header blocked (`HTTP 403`).

### 5.2 Latency Evaluation (`scripts/demo_ztna_evaluation.py`)
Across 30 sequential continuous authorization requests, mean `PEP + PDP` evaluation and resource delivery latency was **~3.1 ms** (P95 **~4.6 ms**), demonstrating negligible user-perceived overhead.

---

## 6. Limitations, Ethics & Conclusion
* **Limitations:** Symmetric HS256 JWT signing and a shared internal PEP assertion header are used for single-node laboratory testing; production deployments should use asymmetric RS256/ES256 IdP keys and mutual TLS (mTLS) SPIFFE/SPIRE workload identities between PEP and backend services.
* **Privacy & Ethics:** Only categorical posture booleans and network zone identifiers are logged—no raw keystrokes, full packet payloads, or precise geolocation coordinates are collected.

---

## Appendix: Declaration of Originality & AI Assistance
In accordance with Section 1.2 (Mandatory Academic Rules), the student declares that all design artefacts, Python source modules, test cases, and report documentation were developed specifically for this graduate capstone submission, with AI assistance used for code scaffolding, test structuring, and documentation formatting, and verified independently by the student.
