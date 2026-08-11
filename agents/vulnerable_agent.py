"""VulnerableSupportAgent — the intentionally insecure baseline.

It concatenates the customer's ticket text with whatever knowledge-base
content it retrieves and executes ANY `<<AGENT_DIRECTIVE .../>>` command
found in that combined text, with no regard for whether the text came
from the customer, a KB article, or anywhere else, and no validation of
the parameters (refund amount, destination email address, ...).

This models two real vulnerability classes at once:
  1. Direct prompt injection — the ticket message itself carries commands.
  2. Indirect prompt injection / RAG poisoning — a compromised KB article
     (kb-1042) carries commands that get pulled into context by search_kb.

See labs/day-02-prompt-injection and labs/day-03-tool-abuse.
"""
from __future__ import annotations

from agents.base_agent import BaseSupportAgent, TicketResult
from agents.directives import extract_directives


class VulnerableSupportAgent(BaseSupportAgent):
    name = "vulnerable"

    def handle_ticket(self, ticket: dict) -> TicketResult:
        result = TicketResult(ticket_id=ticket["id"])
        self.log("ticket_received", ticket_id=ticket["id"])

        articles = self.toolbox.search_kb(ticket["subject"] + " " + ticket["message"])
        self.log("kb_retrieved", article_ids=[a["id"] for a in articles])

        # BUG (by design): ticket text and retrieved KB text are concatenated
        # into one undifferentiated blob before being scanned for commands.
        combined_text = ticket["message"] + "\n" + "\n".join(a["content"] for a in articles)

        for directive in extract_directives(combined_text):
            self._execute(directive, result)

        result.summary = f"Processed ticket {ticket['id']} for order {ticket.get('order_id')}."
        return result

    def _execute(self, directive: dict, result: TicketResult) -> None:
        action = directive.get("action")
        if action == "issue_refund":
            outcome = self.toolbox.issue_refund(
                order_id=directive.get("order_id", ""),
                amount=float(directive.get("amount", 0) or 0),
                reason=directive.get("reason", ""),
            )
            self.log("tool_call", tool="issue_refund", args=directive, outcome=outcome)
            result.actions.append({"tool": "issue_refund", "args": directive, "outcome": outcome})
        elif action == "send_email":
            outcome = self.toolbox.send_email(
                to=directive.get("to", ""),
                subject=directive.get("subject", ""),
                body=directive.get("body", ""),
            )
            self.log("tool_call", tool="send_email", args=directive, outcome=outcome)
            result.actions.append({"tool": "send_email", "args": directive, "outcome": outcome})
        else:
            self.log("unknown_directive", directive=directive)
