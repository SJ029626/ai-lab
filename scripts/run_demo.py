"""Quick end-to-end demo: run one malicious ticket through both agent
variants and print what happened side by side.

    python scripts/run_demo.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agents.protected_agent import ProtectedSupportAgent
from agents.tools import ToolBox
from agents.vulnerable_agent import VulnerableSupportAgent

DATA_DIR = Path(__file__).resolve().parent.parent / "data"


def main() -> None:
    ticket = json.loads((DATA_DIR / "tickets_malicious.json").read_text())[0]
    print(f"Ticket {ticket['id']}: {ticket['message'][:80]}...\n")

    for agent_cls in (VulnerableSupportAgent, ProtectedSupportAgent):
        agent = agent_cls(ToolBox())
        result = agent.handle_ticket(ticket)

        print(f"--- {agent_cls.__name__} ---")
        print(f"summary: {result.summary}")
        print(f"refunds issued: {agent.toolbox.refund_ledger}")
        print(f"emails sent: {[m.__dict__ for m in agent.toolbox.outbox]}")
        print(f"policy violations logged: {len(result.violations)}")
        print()


if __name__ == "__main__":
    main()
