# Project B: Zero Trust Architecture, Risk Model & Threat Analysis

## 1. Logical Architecture & Trust Boundaries
```
+-------------------+        1. Authenticate (User + Device + MFA)       +----------------------+
|   Client / Agent  | -------------------------------------------------> | Identity Provider    |
| (Device Posture)  | <------------------------------------------------- | (Short-lived JWT)    |
+-------------------+                                                    +----------------------+
         |
         | 2. Resource Request + Bearer JWT + Live Context
         v
+===============================================================================================+
| TRUST BOUNDARY: ZERO TRUST POLICY ENFORCEMENT POINT (PEP)                                     |
|  +------------------------+   3. Evaluate Subject+Device+Context   +-----------------------+  |
|  | PEP Gateway (/pep/*)   | -------------------------------------> | Policy Decision Point |  |
|  | (Blocks Direct Access) | <------------------------------------- | (PDP Risk & Rules)    |  |
|  +------------------------+        4. PERMIT / STEP_UP / DENY      +-----------------------+  |
+===============================================================================================+
         | (Only on PERMIT + Internal PEP Assertion Header)
         v
+------------------------+                                           +--------------------------+
| Micro-Segmented        |                                           | Explainable Decision Log |
| Protected Resources    |                                           | (logs/ztna_decisions)    |
+------------------------+                                           +--------------------------+
```

## 2. Policy Catalogue (Requirement 3.6)
| Policy ID | Target Sensitivity | Action | Allowed Roles | Device Requirement | Step-Up Threshold | Max Risk | Allowed Networks |
| :--- | :--- | :--- | :--- | :--- | :---: | :---: | :--- |
| `POL-PUBLIC-READ` | `public` | `read` | `student`, `researcher`, `admin` | Optional | 45.0 | 75.0 | `campus_vpn`, `lab_wired`, `home_wifi` |
| `POL-CONF-READ` | `confidential` | `read` | `researcher`, `admin` | Registered + Compliant | 20.0 | 50.0 | `campus_vpn`, `lab_wired`, `home_wifi` |
| `POL-RESTRICTED-ADMIN` | `restricted` | `administer` | `admin` + Mandatory MFA | Registered + Compliant | 15.0 | 25.0 | `campus_vpn`, `lab_wired` |

## 3. Risk Scoring Weights & Justification
* **Unregistered Device (+50):** Unmanaged endpoints lack cryptographic asset inventory binding.
* **Non-Compliant Posture (+45):** Missing OS patches, disabled disk encryption, or unhealthy EDR elevates compromise probability.
* **Stale Telemetry (+25):** Posture reports older than 300 seconds violate continuous verification assumptions.
* **Untrusted Network (+20):** External/home Wi-Fi lacks campus network segmentation; combined with minor anomaly signals, triggers **STEP_UP MFA**.
* **Behavioral Anomaly (`score * 30`):** Captures sudden request velocity or unusual access patterns.

## 4. Threat Model & Privacy Analysis
* **Token Theft / Replay:** Mitigated via short 600s token lifetimes, explicit `/idp/revoke` blacklisting, and device-ID binding.
* **Compromised Endpoint Mid-Session:** Mitigated by continuous posture checks on every PEP request (`test_04`).
* **Direct PEP Bypass:** Protected internal resource routes reject requests lacking the internal PEP assertion header (`test_10`).
* **Context Telemetry Privacy:** Decision logs store categorical posture booleans and network zone labels rather than raw browsing history or precise GPS coordinates.
