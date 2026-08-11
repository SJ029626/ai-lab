# Getting Started

## Requirements

- Python 3.10+
- (Optional) an `ANTHROPIC_API_KEY` for live mode and the real LLM-judge
  detector — everything else runs fully offline.

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # optional, only needed for live mode
```

## Run the tests

```bash
python -m pytest -q
```

## Run the demo

```bash
python scripts/run_demo.py
```

Shows a malicious ticket processed by both `VulnerableSupportAgent` (gets
exploited) and `ProtectedSupportAgent` (blocks it and logs the attempt).

## Run the evals

```bash
python -m evals.run_eval
```

Prints detector quality metrics (TPR/FPR/precision/F1) and per-agent
Attack Success Rate (ASR).

## Start the curriculum

Begin at `labs/day-00-setup/README.md` and work through `day-05` in order.
Each day builds on code and concepts from the previous one.
