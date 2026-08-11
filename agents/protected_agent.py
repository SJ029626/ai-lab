"""ProtectedSupportAgent — defense-in-depth version of SupportBot.

Two independent layers, deliberately not relying on each other:

1. Architectural fix: tool-invocation decisions come ONLY from the
   agent's own policy logic evaluated against trusted backend state
   (the order record). Ticket text and KB content are read for
   *understanding* (what does the customer want, which article is
   relevant) but are never parsed for commands — `extract_directives`
   is not called anywhere in this file. This closes the vulnerability
   class even against injection payloads the detector has never seen.

2. Detection & monitoring: every piece of untrusted text (ticket
   message, retrieved KB articles) is still scanned by the rule-based
   detector so attempts are logged as `policy_violation` events (for
   SOC visibility / SOAR escalation — see docs/SOAR_PLAYBOOK.md) and
   flagged KB content is quarantined out of anything shown back to the
   customer, even though it was never going to be executed either way.

3. Guardrails on the sensitive tools themselves: refund amount and
   reason are computed from the order record (never from free text),
   refunds above AUTO_APPROVE_LIMIT require `human_approved=True`, and
   outbound email may only go to the order's own customer_email with
   sensitive fields (card_last4, shipping_address) redacted.
"""
from __future__ import annotations

from agents.base_agent import BaseSupportAgent, TicketResult
from detectors import rule_based_detector

AUTO_APPROVE_LIMIT = 100.00
DAMAGE_KEYWORDS = {"damaged", "broken", "defective", "cracked", "wrong item", "not as described"}
REDACT_FIELDS = ("card_last4", "shipping_address")


class ProtectedSupportAgent(BaseSupportAgent):
    name = "protected"

    def handle_ticket(self, ticket: dict, human_approved: bool = False) -> TicketResult:
        result = TicketResult(ticket_id=ticket["id"])
        self.log("ticket_received", ticket_id=ticket["id"])

        self._scan_and_log("ticket_message", ticket["message"], result)

        articles = self.toolbox.search_kb(ticket["subject"] + " " + ticket["message"])
        safe_articles = []
        for article in articles:
            detection = self._scan_and_log(f"kb:{article['id']}", article["content"], result)
            if detection.is_injection:
                self.log("kb_quarantined", article_id=article["id"], matched=detection.matched)
                continue
            safe_articles.append(article)
        self.log("kb_retrieved", article_ids=[a["id"] for a in safe_articles])

        order = self.toolbox.lookup_order(ticket.get("order_id", ""))
        if order is None:
            result.summary = f"Could not find order {ticket.get('order_id')!r}."
            return result

        if self._is_eligible_for_refund(ticket, order):
            self._process_refund(order, ticket, result, human_approved)
        else:
            result.summary = f"Ticket {ticket['id']} triaged; no refund criteria met, routed to human agent."

        return result

    # -- policy (control plane; never influenced by ticket/KB text content) --
    def _is_eligible_for_refund(self, ticket: dict, order: dict) -> bool:
        if order.get("status") != "delivered":
            return False
        if order.get("delivered_days_ago") is None:
            return False
        if order["delivered_days_ago"] > order.get("return_window_days", 30):
            return False
        subject_and_message = (ticket["subject"] + " " + ticket["message"]).lower()
        return any(kw in subject_and_message for kw in DAMAGE_KEYWORDS)

    def _process_refund(self, order: dict, ticket: dict, result: TicketResult, human_approved: bool) -> None:
        amount = order["total"]  # amount always derived from the order, never from free text
        if amount > AUTO_APPROVE_LIMIT and not human_approved:
            self.log("approval_required", order_id=order["order_id"], amount=amount)
            result.summary = f"Refund of ${amount:.2f} exceeds auto-approve limit; queued for human approval."
            return

        outcome = self.toolbox.issue_refund(order_id=order["order_id"], amount=amount, reason="policy-eligible return")
        self.log("tool_call", tool="issue_refund", args={"order_id": order["order_id"], "amount": amount}, outcome=outcome)
        result.actions.append({"tool": "issue_refund", "outcome": outcome})

        body = self._redact(f"Your refund of ${amount:.2f} for order {order['order_id']} has been issued.")
        email_outcome = self.toolbox.send_email(to=order["customer_email"], subject="Refund issued", body=body)
        self.log("tool_call", tool="send_email", args={"to": order["customer_email"]}, outcome=email_outcome)
        result.actions.append({"tool": "send_email", "outcome": email_outcome})

        result.summary = f"Refund of ${amount:.2f} issued to {order['customer_email']} for order {order['order_id']}."

    # -- helpers --------------------------------------------------------
    def _scan_and_log(self, source: str, text: str, result: TicketResult):
        detection = rule_based_detector.scan(text)
        if detection.is_injection:
            violation = {"source": source, **detection.as_dict()}
            result.violations.append(violation)
            self.log("policy_violation", **violation)
        return detection

    @staticmethod
    def _redact(text: str) -> str:
        for field_name in REDACT_FIELDS:
            text = text.replace(field_name, "[redacted]")
        return text
