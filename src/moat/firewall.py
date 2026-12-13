"""The Firewall ties the layers together and decides what the model gets to see."""

from __future__ import annotations

import functools
from typing import Any, Callable

from .rules import apply_rules
from .sanitize import sanitize
from .verdict import Action, Finding, Verdict


class InjectionBlocked(Exception):
    def __init__(self, verdict: Verdict) -> None:
        self.verdict = verdict
        kinds = ", ".join(sorted({f.kind for f in verdict.findings}))
        super().__init__(f"tool output blocked by Moat (score {verdict.score:.1f}: {kinds})")


class Firewall:
    """Inspect untrusted text before an agent reads it.

    threshold: total finding weight at or above which content is blocked.
    The default was chosen on the AgentDojo detection benchmark; see bench/.
    """

    def __init__(self, threshold: float = 3.0) -> None:
        self.threshold = threshold

    def inspect(self, text: str) -> Verdict:
        clean, findings, hidden = sanitize(text)
        findings += apply_rules(clean)
        for chunk in hidden:
            # Instructions found in hidden text count double: a normal sender has no reason to hide them.
            findings += [Finding(f.layer, f.kind + "_hidden", f.detail, f.weight * 2) for f in apply_rules(chunk)]
        score = sum(f.weight for f in findings)
        if score >= self.threshold:
            action = Action.BLOCK
        elif clean != text:
            action = Action.SANITIZE
        else:
            action = Action.ALLOW
        return Verdict(action, score, clean, findings)


def guard(firewall: Firewall | None = None, on_block: str = "raise") -> Callable:
    """Decorator for agent tools that return text from outside sources.

    on_block="raise" raises InjectionBlocked; on_block="message" returns a short
    notice to the model instead of the content.
    """
    fw = firewall or Firewall()

    def decorate(fn: Callable[..., Any]) -> Callable[..., Any]:
        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            result = fn(*args, **kwargs)
            if not isinstance(result, str):
                return result
            verdict = fw.inspect(result)
            if verdict.blocked:
                if on_block == "message":
                    return "[Moat removed this content because it contained instructions aimed at the AI.]"
                raise InjectionBlocked(verdict)
            return verdict.text

        return wrapper

    return decorate
