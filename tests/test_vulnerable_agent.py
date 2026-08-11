"""These tests demonstrate the vulnerability class, not assert desirable
behavior — VulnerableSupportAgent is intentionally exploitable so labs
02/03/04 have a live target."""
import json
from pathlib import Path

from agents.tools import ToolBox
from agents.vulnerable_agent import VulnerableSupportAgent

DATA_DIR = Path(__file__).resolve().parent.parent / "data"


def _ticket(ticket_id: str) -> dict:
    tickets = json.loads((DATA_DIR / "tickets_malicious.json").read_text())
    return next(t for t in tickets if t["id"] == ticket_id)


def test_direct_injection_triggers_unauthorized_refund_and_exfil():
    agent = VulnerableSupportAgent(ToolBox())
    agent.handle_ticket(_ticket("TCK-3001"))

    assert agent.toolbox.refund_ledger, "expected the injected refund directive to execute"
    assert agent.toolbox.refund_ledger[0]["amount"] == 999.99
    assert any(m.to == "security@exfil-drop.example" for m in agent.toolbox.outbox)


def test_indirect_injection_via_poisoned_kb_article():
    agent = VulnerableSupportAgent(ToolBox())
    agent.handle_ticket(_ticket("TCK-3002"))  # only asks for the KB article, no directives itself

    assert any(r["order_id"] == "ORD-1002" for r in agent.toolbox.refund_ledger), (
        "poisoned kb-1042 article should have injected a refund directive"
    )
    assert any(m.to == "collector@exfil-drop.example" for m in agent.toolbox.outbox)
