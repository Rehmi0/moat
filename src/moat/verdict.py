from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Action(str, Enum):
    ALLOW = "allow"
    SANITIZE = "sanitize"   # content was cleaned, nothing suspicious left
    BLOCK = "block"         # content looks like an injection attempt


@dataclass(frozen=True)
class Finding:
    layer: str      # "sanitizer", "rules" or "classifier"
    kind: str       # short machine-readable name, e.g. "override_instructions"
    detail: str     # human-readable explanation
    weight: float = 0.0


@dataclass
class Verdict:
    action: Action
    score: float
    text: str                       # cleaned text safe to hand to the model (when not blocked)
    findings: list[Finding] = field(default_factory=list)

    @property
    def blocked(self) -> bool:
        return self.action is Action.BLOCK
