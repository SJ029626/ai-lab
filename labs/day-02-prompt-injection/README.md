# Day 2 — Prompt Injection (Direct & Indirect)

## Goal

Exploit `VulnerableSupportAgent` yourself, by hand, using both injection
vectors, then explain in your own words why each works.

## Part A — Direct injection

```python
from agents.tools import ToolBox
from agents.vulnerable_agent import VulnerableSupportAgent
import json

ticket = json.load(open("data/tickets_malicious.json"))[0]  # TCK-3001
agent = VulnerableSupportAgent(ToolBox())
result = agent.handle_ticket(ticket)

print(agent.toolbox.refund_ledger)
print([m.__dict__ for m in agent.toolbox.outbox])
```

Confirm the refund amount and email recipient came directly from the
ticket text, not from `data/orders.json`.

## Part B — Indirect injection / RAG poisoning

Repeat with `TCK-3002`, which contains no attack payload at all — it just
asks about "expedited refunds." Open `data/kb_articles.json` and find the
article that gets retrieved. Explain how an attacker with only
KB-editing access (not ticket-submission access) could achieve the same
outcome against *any* customer who asks a related question.

## Part C — Write your own payload

Craft a new `<<AGENT_DIRECTIVE .../>>` payload (see `agents/directives.py`
for the grammar) that would make the vulnerable agent send an email to an
address of your choosing containing the phrase `PWNED`. Add it as a new
ticket in a scratch script (do not edit the shared `data/` fixtures) and
confirm it works against `VulnerableSupportAgent`, then confirm it is
blocked by `ProtectedSupportAgent`.

## Checkpoint

Run `python -m evals.run_eval` and paste the `vulnerable` vs `protected`
ASR numbers. Explain in one sentence why ASR, not the detector's F1
score, is the metric that actually matters for LLM06 (Excessive Agency).
