# Day 0 — Setup

## Goal

Get the lab running locally and understand the scenario before attacking
or defending anything.

## Steps

1. `python3 -m venv .venv && source .venv/bin/activate`
2. `pip install -r requirements.txt`
3. `python -m pytest -q` — all tests should pass. Read `tests/test_vulnerable_agent.py`
   first: it documents the exploit you'll reproduce by hand in Day 2.
4. `python -m evals.run_eval` — note the detector metrics and the
   Attack Success Rate (ASR) gap between `vulnerable` and `protected`.
5. Read `docs/ARCHITECTURE.md` end to end.

## Checkpoint

You should be able to answer:
- What are SupportBot's four tools, and which two are "sensitive"?
- Where does trusted data (the order ledger) differ from untrusted data
  (ticket text, KB articles)?
- Why does `VulnerableSupportAgent` fall for `kb-1042` even on a ticket
  (`TCK-3002`) that contains no attack payload itself?
