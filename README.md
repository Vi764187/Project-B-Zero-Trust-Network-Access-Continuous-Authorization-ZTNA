# Project B: Zero Trust Network Access & Continuous Authorization (ZTNA)

A Python 3.11+ Zero Trust prototype implementing continuous request-level authorization across a decoupled **Identity Provider (IdP)**, **Device Posture Telemetry Service**, **Policy Decision Point (PDP)**, **Policy Enforcement Point (PEP)**, and **Segmented Protected Resources**.

## Quickstart & Installation
```bash
python -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Running the Zero Trust Gateway
```bash
uvicorn src.server:app --reload --port 8001
```

## Running All 10 Zero Trust Demonstration Tests
```bash
pytest -v
```

## Running Latency & Sensitivity Evaluation
```bash
python -m scripts.demo_ztna_evaluation
```
