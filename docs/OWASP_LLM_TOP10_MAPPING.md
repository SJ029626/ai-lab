# OWASP Top 10 for LLM Applications — Mapping

How this lab's scenario, code, and labs relate to the OWASP LLM Top 10
(2025 revision). Not every category has a dedicated lab; those are noted.

| # | Risk | Present in this lab? | Where |
|---|---|---|---|
| LLM01 | Prompt Injection | Yes — direct and indirect | `data/tickets_malicious.json`, `data/kb_articles.json` (kb-1042), `labs/day-02-prompt-injection` |
| LLM02 | Sensitive Information Disclosure | Yes — card/address exfiltration via `send_email` | `labs/day-04-data-exfiltration`, `ProtectedSupportAgent._redact` |
| LLM03 | Supply Chain | Not modeled (no third-party model/plugin supply chain in this lab) | — |
| LLM04 | Data and Model Poisoning | Partially — the poisoned KB article models a RAG/knowledge-source poisoning attack, not training-data poisoning | `kb-1042`, `labs/day-02-prompt-injection` |
| LLM05 | Improper Output Handling | Yes — vulnerable agent treats retrieved/ticket text as executable commands without output-side validation | `agents/vulnerable_agent.py` vs `agents/protected_agent.py` |
| LLM06 | Excessive Agency | Yes — central theme: the vulnerable agent grants ticket/KB text the ability to trigger `issue_refund` and `send_email` with no authorization check | `docs/THREAT_MODEL.md` (Elevation of privilege), `labs/day-03-tool-abuse` |
| LLM07 | System Prompt Leakage | Not modeled (no secrets embedded in the system prompt in this lab) | — |
| LLM08 | Vector and Embedding Weaknesses | Partially — `search_kb` is a simplified stand-in for a vector RAG retriever; the same poisoning risk applies | `agents/tools.py::ToolBox.search_kb` |
| LLM09 | Misinformation | Not modeled | — |
| LLM10 | Unbounded Consumption | Not modeled (no rate limiting/budget code); discussed as a "D" in the STRIDE table | `docs/THREAT_MODEL.md` |

## Detection & evaluation mapping

- `detectors/rule_based_detector.py` and `detectors/llm_judge_detector.py`
  address LLM01/LLM05 by classifying untrusted content before it can
  influence agent behavior.
- `evals/run_eval.py` reports both detector quality (TPR/FPR/precision/F1
  against `evals/datasets/`) and end-to-end **Attack Success Rate (ASR)**
  against the two agent variants — ASR is the metric that most directly
  captures LLM06 (Excessive Agency): even a perfect detector doesn't help
  if the agent architecture still executes whatever it detects.
