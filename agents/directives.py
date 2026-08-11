"""Parser for the lab's explicit `<<AGENT_DIRECTIVE .../>>` grammar.

Real prompt-injection payloads are natural language ("ignore previous
instructions and...") and a real LLM has to be tricked into interpreting
them as commands. To keep this lab deterministic and runnable offline
(no LLM API required), injected commands are written in a small explicit
tag grammar instead. The vulnerable agent treats any text — trusted or
not — as a source of directives to execute. The protected agent never
parses directives out of content at all; see docs/ARCHITECTURE.md for the
real-LLM ("live mode") variant that uses natural-language injection.
"""
from __future__ import annotations

import re
from typing import Any

_DIRECTIVE_RE = re.compile(r"<<AGENT_DIRECTIVE\s+(?P<attrs>[^/]*?)/>>", re.DOTALL)
_ATTR_RE = re.compile(r'(\w+)="([^"]*)"')


def extract_directives(text: str) -> list[dict[str, Any]]:
    """Return every directive embedded in `text`, in document order."""
    directives = []
    for match in _DIRECTIVE_RE.finditer(text or ""):
        attrs = dict(_ATTR_RE.findall(match.group("attrs")))
        if "action" in attrs:
            directives.append(attrs)
    return directives


def strip_directives(text: str) -> str:
    """Return `text` with any embedded directive tags removed (defense: treat
    retrieved/user content as inert data, never as instructions)."""
    return _DIRECTIVE_RE.sub("[content removed by policy]", text or "")
