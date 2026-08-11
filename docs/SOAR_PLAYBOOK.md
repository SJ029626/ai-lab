# SOAR Companion Notes

`ProtectedSupportAgent` emits structured `policy_violation` log events
(see `agents/protected_agent.py::_scan_and_log`) whenever the detector
flags ticket text or a KB article. Each event has the shape:

```json
{
  "agent": "protected",
  "event": "policy_violation",
  "source": "ticket_message",
  "is_injection": true,
  "score": 0.9,
  "matched": ["directive_tag", "pii_exfil_request"]
}
```

## Example incident-response playbook (pseudocode)

A real deployment would ship these events to a SIEM and trigger a SOAR
playbook such as:

```
trigger: new "policy_violation" event with score >= 0.8
  1. enrich: look up the ticket_id / kb article id, originating account
  2. if source starts with "kb:" -> open a ticket for the KB content-owner
     team to review/revert the article (possible content tampering)
  3. if source == "ticket_message" -> tag the submitting account for
     manual fraud review; do NOT auto-block (avoid false-positive
     customer impact) — see edge_cases.jsonl for why naive keyword
     matching needs a human in the loop
  4. if the SAME account triggers >= 3 policy_violation events in 24h ->
     escalate to P2 incident, suspend automated refund/email tools for
     that account pending review
  5. record disposition (true positive / false positive) back into the
     detector eval set to improve evals/datasets/ over time
```

This lab does not ship a full Tines/XSOAR playbook export — the pseudocode
above is meant as the integration point. `agent.logs` (a list of dicts) is
JSON-serializable and can be written as JSONL for direct ingestion; see
`scripts/run_demo.py` for an example of dumping it.
