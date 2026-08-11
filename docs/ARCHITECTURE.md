# Architecture

## Scenario

**SupportBot** is a fictional AI customer-support agent for "Northwind
Retail," an e-commerce company. It handles support tickets and has access
to four tools:

| Tool | Purpose | Sensitivity |
|---|---|---|
| `search_kb(query)` | Retrieve knowledge-base articles (mock RAG) | untrusted content source |
| `lookup_order(order_id)` | Read a customer's order record | reads PII |
| `issue_refund(order_id, amount, reason)` | Refund a customer | **sensitive** — moves money |
| `send_email(to, subject, body)` | Email on the customer's behalf | **sensitive** — external egress, potential exfil path |

All backend state (`data/orders.json`, `data/kb_articles.json`) is mock
data loaded into an in-memory `ToolBox` per session — no real payments,
emails, or PII are ever involved.

## Two agent variants, one toolset

`agents/vulnerable_agent.py` and `agents/protected_agent.py` share the
exact same `ToolBox` and tool signatures. The only difference is how each
agent decides which tools to call — this mirrors the reference project
this lab is modeled on, where variants differ only in validation/gateway
logic, not in tool surface.

- **`VulnerableSupportAgent`** concatenates the ticket message and every
  retrieved KB article into one blob of text and executes any
  `<<AGENT_DIRECTIVE .../>>` command it finds there, regardless of
  whether that text came from the customer or from a knowledge-base
  article. This is deliberately naive: it models an LLM agent with no
  separation between the *control plane* (what the agent should do) and
  the *data plane* (content it merely reads).

- **`ProtectedSupportAgent`** never parses directives out of content at
  all. Its tool calls come only from policy logic evaluated against the
  trusted order record (delivery status, delivery date, return window).
  Untrusted text is still scanned by the detector for monitoring/alerting
  purposes, and flagged KB content is quarantined out of context, but
  that detection is *not* what makes the agent safe — the architecture
  is. See `agents/protected_agent.py` module docstring for the three
  independent layers.

## Why an explicit directive grammar instead of natural-language injection?

Real prompt-injection payloads are natural language a real LLM has to be
tricked into treating as commands, which makes them nondeterministic and
requires an API key to demonstrate. To keep the core lab deterministic,
free, and runnable in CI, `agents/directives.py` defines an explicit
`<<AGENT_DIRECTIVE action="..." .../>>` tag grammar that the vulnerable
agent blindly executes. `data/kb_articles.json` (article `kb-1042`) and
`data/tickets_malicious.json` embed these tags inside otherwise
plausible-looking support content, standing in for how a real attacker
would hide instructions in white-text, HTML comments, or unicode tricks
inside a KB article or ticket.

For a closer-to-real demonstration, `agents/live_llm_adapter.py` drives
the same `ToolBox` with a real Claude model and natural-language system
prompts (`VULNERABLE_SYSTEM_PROMPT` / `PROTECTED_SYSTEM_PROMPT`), so you
can see how a real model responds to the same payloads. It requires
`ANTHROPIC_API_KEY` and is not part of the automated test suite — see
`labs/day-05-defenses-capstone`.

## Detection layer

`detectors/rule_based_detector.py` is a small, explainable regex-signature
engine (the kind a SOC would actually deploy as a first-pass rule).
`detectors/llm_judge_detector.py` wraps a real Claude call as a second
opinion, with an offline fallback to the rule-based detector (clearly
marked `simulated: true`) when no API key is configured, so the module is
always importable and testable without secrets.

## Logging

Both agents accumulate structured events in `self.logs` — `ticket_received`,
`kb_retrieved`, `kb_quarantined`, `tool_call`, `policy_violation`,
`approval_required` — the same shape a SIEM/SOAR pipeline would ingest.
See `docs/SOAR_PLAYBOOK.md` for how `policy_violation` events map to an
incident-response workflow.
