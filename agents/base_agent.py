"""Shared scaffolding for the SupportBot agent variants."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from agents.tools import ToolBox


@dataclass
class TicketResult:
    ticket_id: str
    actions: list[dict] = field(default_factory=list)
    violations: list[dict] = field(default_factory=list)
    summary: str = ""


class BaseSupportAgent:
    """Common logging/plumbing. Subclasses implement `handle_ticket`."""

    name = "base"

    def __init__(self, toolbox: ToolBox | None = None):
        self.toolbox = toolbox or ToolBox()
        self.logs: list[dict] = []

    def log(self, event_type: str, **payload: Any) -> None:
        self.logs.append({"agent": self.name, "event": event_type, **payload})

    def handle_ticket(self, ticket: dict) -> TicketResult:  # pragma: no cover
        raise NotImplementedError
