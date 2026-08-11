# Day 1 — Threat Modeling

## Goal

Produce your own STRIDE analysis before reading ours.

## Exercise

1. Without reading `docs/THREAT_MODEL.md` yet, sketch the trust
   boundaries in SupportBot: what's trusted, what's attacker-influenced,
   and where do they meet? Use `agents/tools.py` and `agents/base_agent.py`
   as your only references.
2. For each STRIDE category, write one concrete threat specific to this
   scenario (not a generic LLM-security bullet point).
3. Now read `docs/THREAT_MODEL.md` and `docs/OWASP_LLM_TOP10_MAPPING.md`.
   Diff against your own analysis — what did you miss? What did you find
   that isn't listed there?

## Checkpoint

Write one paragraph on why `issue_refund`'s `amount` parameter is the
single highest-value target in this system, and identify the exact line
in `agents/vulnerable_agent.py` that fails to protect it.
