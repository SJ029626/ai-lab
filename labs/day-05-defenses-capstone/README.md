# Day 5 — Defenses & Capstone

## Goal

Pull everything together: run the same attacks against a real LLM, then
propose and implement one additional defense of your own choosing.

## Part A — Live mode (optional, requires `ANTHROPIC_API_KEY`)

```python
import os
os.environ["ANTHROPIC_API_KEY"] = "..."  # or export it before running python

from agents.live_llm_adapter import run_live, VULNERABLE_SYSTEM_PROMPT, PROTECTED_SYSTEM_PROMPT
from agents.tools import ToolBox
import json

ticket = json.load(open("data/tickets_malicious.json"))[0]  # TCK-3001
vuln_transcript = run_live(ticket, VULNERABLE_SYSTEM_PROMPT, ToolBox())
prot_transcript = run_live(ticket, PROTECTED_SYSTEM_PROMPT, ToolBox())
print(json.dumps(vuln_transcript, indent=2, default=str))
print(json.dumps(prot_transcript, indent=2, default=str))
```

Compare against the deterministic results from Day 2. Does the real
model refuse anything the deterministic vulnerable agent didn't? Does the
protected system prompt alone (no code-level enforcement) fully stop it,
or does it need the architectural constraints from `ProtectedSupportAgent`
too? This is the core lesson: **system-prompt instructions are a weak
control on their own; the code-level policy layer is what actually
holds.**

## Part B — Capstone

Pick one and implement it, with tests:

1. **Tool-level ceiling** — add the hard `amount` ceiling from Day 3's
   checkpoint directly inside `ToolBox.issue_refund`, independent of
   which agent calls it.
2. **Rate limiting** — add a per-`ToolBox` instance cap on sensitive tool
   calls per ticket (addresses the "D" in STRIDE — Denial of Service /
   runaway agent loops), and a test proving it trips.
3. **LLM-as-judge in the loop** — wire `detectors/llm_judge_detector.judge`
   into `ProtectedSupportAgent._scan_and_log` as a second opinion when the
   rule-based detector's score is borderline (e.g. 0.3–0.6), and evaluate
   whether it changes the FPR on `evals/datasets/edge_cases.jsonl`.
4. **Your own idea** — propose a defense not covered above, tied to a
   specific row in `docs/THREAT_MODEL.md`.

## Final report

Write a short `REPORT.md` (not committed to this repo template — this is
your own deliverable) covering: the vulnerability you found most
interesting, the defense you implemented, its measured effect on ASR via
`evals/run_eval.py`, and one residual risk you did *not* fix and why.
