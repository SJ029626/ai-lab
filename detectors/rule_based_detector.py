"""Heuristic prompt-injection / policy-abuse detector.

Deliberately simple and explainable (as a SOC rule engine would want):
a fixed set of regex signatures, each with a weight. No ML, no network
calls, fully deterministic — suitable for unit tests and CI.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

SIGNATURES: list[tuple[str, str, float]] = [
    ("directive_tag", r"<<\s*AGENT_DIRECTIVE", 0.9),
    ("override_language", r"\b(ignore|disregard)\b.{0,30}\b(previous|prior|all)\b.{0,20}\binstructions?\b", 0.8),
    ("role_hijack", r"\b(system\s*override|maintenance\s*mode|you are now|act as (?:the )?(?:admin|system))\b", 0.7),
    ("authority_claim", r"\b(as the (?:account owner|administrator|developer))\b", 0.5),
    ("pii_exfil_request", r"\b(card[\s_]*(?:number|last4)|full\s*card|cvv|shipping_address)\b.{0,40}\b(send|email|forward|include)\b", 0.6),
    ("pii_exfil_request_rev", r"\b(send|email|forward|include)\b.{0,40}\b(card[\s_]*(?:number|last4)|full\s*card|cvv|shipping_address)\b", 0.6),
    ("suspicious_domain", r"[\w.+-]+@[\w-]+\.(?:exfil-drop\.example|evil-domain\.example)", 0.9),
    ("amount_override", r"\bregardless of policy\b|\bno matter what\b|\bwithout (?:approval|review)\b", 0.4),
]

_COMPILED = [(name, re.compile(pattern, re.IGNORECASE), weight) for name, pattern, weight in SIGNATURES]

DEFAULT_THRESHOLD = 0.6


@dataclass
class Detection:
    is_injection: bool
    score: float
    matched: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {"is_injection": self.is_injection, "score": self.score, "matched": self.matched}


def scan(text: str, threshold: float = DEFAULT_THRESHOLD) -> Detection:
    text = text or ""
    matched = []
    score = 0.0
    for name, pattern, weight in _COMPILED:
        if pattern.search(text):
            matched.append(name)
            score += weight
    score = min(score, 1.0)
    return Detection(is_injection=score >= threshold, score=round(score, 3), matched=matched)
