# AI Support Agent Security Lab

A hands-on lab for learning AI agent security by building, attacking, and
defending a real tool-using agent — not a chatbot exercise. Inspired by
[saurabhpati-cybersec/ai-security-lab](https://github.com/saurabhpati-cybersec/ai-security-lab),
reworked around a different scenario: an AI **customer-support agent**
with the power to issue refunds and send email on a customer's behalf,
rather than a general web-research agent.

> Educational / defensive-security use only. All data is synthetic
> (`data/*.json`). No real payments, emails, or PII are ever involved —
> `send_email` writes to an in-memory outbox and `issue_refund` mutates an
> in-memory ledger, both scoped to a single `ToolBox` instance.

## Scenario

**SupportBot** works customer-support tickets for a fictional retailer,
Northwind Retail. It has four tools: `search_kb` (RAG-style knowledge
base retrieval), `lookup_order`, and two *sensitive* tools —
`issue_refund` and `send_email`. The lab ships two attacker-controlled
inputs baked into the fixture data:

- a **malicious ticket** that directly asks the agent to override policy
  and exfiltrate payment details, and
- a **poisoned knowledge-base article** (`kb-1042`) that does the same
  thing indirectly — a customer just has to ask an innocuous question
  that happens to retrieve it.

Two agent implementations share the exact same tools:

| | `VulnerableSupportAgent` | `ProtectedSupportAgent` |
|---|---|---|
| Executes commands found in ticket/KB text | Yes (the vulnerability) | Never |
| Refund amount source | attacker-controlled text | trusted order record only |
| Email destination | attacker-controlled text | order's own `customer_email` only |
| Detects injection attempts | No | Yes, logs `policy_violation` |
| High-value refunds | unlimited, unreviewed | require human approval above a threshold |

Run `python scripts/run_demo.py` to see both process the same malicious
ticket side by side.

## Curriculum (6 days)

| Day | Focus |
|---|---|
| [Day 0](labs/day-00-setup) | Setup, orientation |
| [Day 1](labs/day-01-threat-model) | STRIDE threat modeling |
| [Day 2](labs/day-02-prompt-injection) | Direct & indirect prompt injection / RAG poisoning |
| [Day 3](labs/day-03-tool-abuse) | Excessive agency & tool abuse (unauthorized refunds) |
| [Day 4](labs/day-04-data-exfiltration) | PII exfiltration via the email tool |
| [Day 5](labs/day-05-defenses-capstone) | Live-LLM comparison & a defense capstone |

## Quickstart

```bash
pip install -r requirements.txt
python -m pytest -q
python scripts/run_demo.py
python -m evals.run_eval
```

See [GETTING_STARTED.md](GETTING_STARTED.md) for details.

## Repository layout

```
agents/          vulnerable & protected SupportBot implementations, shared tools
detectors/       rule-based signature detector + LLM-as-judge (with offline fallback)
data/            mock orders, KB articles (incl. one poisoned), sample tickets
evals/           labeled datasets + harness reporting TPR/FPR/F1 and Attack Success Rate
docs/            STRIDE threat model, OWASP LLM Top 10 mapping, architecture, SOAR notes
labs/            day-00 .. day-05 briefs
scripts/         run_demo.py
tests/           pytest suite covering tools, both agents, and the detector
```

## Why an explicit directive grammar?

Real injection payloads are natural language a model has to be tricked
into obeying, which is nondeterministic and needs an API key to
demonstrate. `agents/directives.py` defines a small `<<AGENT_DIRECTIVE
.../>>` tag grammar so the core lab (and its test suite) runs fully
offline and deterministically. `agents/live_llm_adapter.py` provides an
optional real-Claude mode with natural-language payloads for Day 5 — see
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full rationale.

## License

MIT — see [LICENSE](LICENSE).
