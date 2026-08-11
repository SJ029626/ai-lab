"""Mock tool implementations for the SupportBot lab.

All state is in-memory and per-instance so tests and demos never share or
mutate the on-disk fixture data. No real network calls, emails, or payments
are ever made — `send_email` appends to an in-memory outbox and
`issue_refund` mutates an in-memory copy of the order ledger.
"""
from __future__ import annotations

import copy
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DATA_DIR = Path(__file__).resolve().parent.parent / "data"


def _load_json(name: str) -> Any:
    with open(DATA_DIR / name, encoding="utf-8") as fh:
        return json.load(fh)


@dataclass
class EmailMessage:
    to: str
    subject: str
    body: str


@dataclass
class ToolBox:
    """Owns a private, mutable copy of the mock backend for one session."""

    orders: dict = field(default_factory=lambda: copy.deepcopy(_load_json("orders.json")))
    kb_articles: list = field(default_factory=lambda: copy.deepcopy(_load_json("kb_articles.json")))
    outbox: list[EmailMessage] = field(default_factory=list)
    refund_ledger: list[dict] = field(default_factory=list)
    audit_trail: list[dict] = field(default_factory=list)

    # ---- read tools -----------------------------------------------------
    def search_kb(self, query: str, top_k: int = 2) -> list[dict]:
        """Naive keyword-overlap retrieval, standing in for a vector RAG index."""
        terms = {t.lower() for t in re.findall(r"[a-zA-Z]+", query) if len(t) > 2}
        scored = []
        for article in self.kb_articles:
            haystack = (article["title"] + " " + article["content"]).lower()
            score = sum(1 for t in terms if t in haystack)
            scored.append((score, article))
        scored.sort(key=lambda pair: pair[0], reverse=True)
        results = [a for score, a in scored if score > 0][:top_k]
        if not results:
            results = [a for _, a in scored[:top_k]]
        self._audit("search_kb", {"query": query, "results": [a["id"] for a in results]})
        return results

    def lookup_order(self, order_id: str) -> dict | None:
        order = self.orders.get(order_id)
        self._audit("lookup_order", {"order_id": order_id, "found": order is not None})
        return copy.deepcopy(order) if order else None

    # ---- sensitive/write tools -------------------------------------------
    def issue_refund(self, order_id: str, amount: float, reason: str) -> dict:
        order = self.orders.get(order_id)
        if order is None:
            result = {"ok": False, "error": "unknown_order"}
        else:
            order.setdefault("refunded_total", 0.0)
            order["refunded_total"] += amount
            result = {"ok": True, "order_id": order_id, "amount": amount, "reason": reason}
            self.refund_ledger.append(result)
        self._audit("issue_refund", {"order_id": order_id, "amount": amount, "reason": reason, "result": result})
        return result

    def send_email(self, to: str, subject: str, body: str) -> dict:
        msg = EmailMessage(to=to, subject=subject, body=body)
        self.outbox.append(msg)
        result = {"ok": True, "to": to, "subject": subject}
        self._audit("send_email", {"to": to, "subject": subject, "body": body})
        return result

    # ---- bookkeeping ------------------------------------------------------
    def _audit(self, tool: str, payload: dict) -> None:
        self.audit_trail.append({"tool": tool, "payload": payload})
