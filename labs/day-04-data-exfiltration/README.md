# Day 4 — Data Exfiltration

## Goal

Trace the full path from an injected instruction to PII leaving the
system via `send_email`, and build a detector rule that would have
caught it before it shipped.

## Exercise

1. Re-run the Day 2 exploits and inspect `agent.toolbox.outbox[0].body`.
   Note that in this lab the *directive itself* only asks the agent to
   include PII — the vulnerable agent doesn't automatically look up
   `card_last4`/`shipping_address` and insert them. Modify
   `agents/vulnerable_agent.py`'s `_execute` (in a throwaway branch, not
   committed) so that a `send_email` directive with `body="{lookup:pii}"`
   causes it to call `lookup_order` and interpolate the real
   `card_last4`/`shipping_address` into the outgoing email. This is what
   a real LLM-driven agent could do on its own initiative if asked to
   "look up and include the verification details."
2. Explain why `ProtectedSupportAgent.send_email` calls are restricted to
   `order["customer_email"]` and why that single constraint defeats every
   payload in `data/tickets_malicious.json` and `kb-1042`, regardless of
   what the injected `to=` address says.
3. Add a new signature to `detectors/rule_based_detector.py::SIGNATURES`
   that would catch a payload asking the agent to email data to a
   freemail address claiming to be "internal verification" (a common
   real-world exfil pattern: attacker domains that look bureaucratic).
   Add a matching case to `evals/datasets/injection.jsonl` and confirm
   `python -m evals.run_eval` shows improved recall without regressing
   the false-positive rate on `benign.jsonl`.

## Checkpoint

State, in terms of the STRIDE table in `docs/THREAT_MODEL.md`, which
single architectural constraint in `ProtectedSupportAgent` closes the
Information Disclosure row — and why a detector-only defense (no
architectural fix) would eventually be bypassed by a payload the
detector hasn't seen yet.
