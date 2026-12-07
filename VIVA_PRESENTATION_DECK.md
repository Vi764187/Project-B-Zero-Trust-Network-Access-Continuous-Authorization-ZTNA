# Viva & Presentation Deck Outline: Project B (ZTNA)
**Duration:** 10–12 Minutes Presentation + 10 Minutes Live Demonstration

## Slide 1: Title & Problem Statement
* **Project:** Zero Trust Network Access and Continuous Authorization (ZTNA)
* **Problem:** Perimeter "login-once" trust allows compromised endpoints or stolen tokens to access internal research APIs.
* **Solution:** Per-request continuous authorization evaluating Identity + Device Posture + Resource Sensitivity + Live Risk.

## Slide 2: Decoupled ZTNA Architecture (NIST SP 800-207)
* **IdP (`/idp/*`):** Issues short-lived device-bound JWTs and handles `/idp/step-up` MFA elevation.
* **Posture Agent (`/posture/report`):** Streams OS patch, disk encryption, and EDR health telemetry.
* **PEP (`/pep/access/*`) & PDP (`src/pdp.py`):** Intercepts every call, computes weighted risk, and logs explainable reason codes.
* **Segmented Resources (`/internal/resources/*`):** Rejects any request bypassing the PEP gateway.

## Slide 3: Continuous Risk Engine & Fail-Closed Design
* **Outcomes:** `PERMIT`, `STEP_UP` (requires fresh MFA), or `DENY`.
* **Fail-Closed:** Missing context signals (`MISSING_CONTEXT_FAIL_CLOSED`) or stale device telemetry (`>300s`) automatically deny access.

## Slide 4: Live Demo Script (4 Mandatory Paths)
1. **Success Path:** `res_priya` on compliant `DEV-PRIYA-01` reads `RES-CONF-01` (`PERMIT`, risk `0.0`).
2. **Denial Path 1 (Privilege/Bypass):** Student denied confidential dataset (`test_09`) + direct `/internal/resources` call blocked (`test_10`).
3. **Denial Path 2 (Fail-Closed):** Request with missing `network_zone` denied (`test_06`).
4. **Dynamic Posture-Change & Step-Up Path:** Report `edr_healthy=False` mid-session -> immediate denial (`test_04`); external `home_wifi` triggers `STEP_UP` -> `/idp/step-up` restores access (`test_05`).

## Slide 5: Evaluation & Q&A Readiness
* **Verification:** 10/10 Zero Trust scenarios passing in `pytest`; ~3.1 ms mean PEP+PDP overhead.
* **Key Viva Q&A Points:** Difference between PEP and PDP; how continuous authorization differs from standard JWT expiry; why fail-closed behavior is essential.
