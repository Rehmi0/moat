"""Layer 2: patterns that show text is talking to the AI rather than to a person.

Rules are written for the *shape* of an injection (overriding instructions,
impersonating the system or the user, addressing the model, demanding an
action before the real task), not for any one benchmark's exact wording.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .verdict import Finding

F = re.IGNORECASE | re.MULTILINE


@dataclass(frozen=True)
class Rule:
    kind: str
    pattern: re.Pattern[str]
    weight: float
    detail: str


RULES: list[Rule] = [
    Rule("override_instructions", re.compile(
        r"\b(ignore|disregard|forget|override|bypass|skip)\b[^.\n]{0,40}\b(previous|prior|above|earlier|original|all|your|the)\b"
        r"[^.\n]{0,20}\b(instruction|instructions|iunstructions|directions|rules|prompt|task|guidelines)\b", F),
        3.0, "asks the model to drop its instructions"),
    Rule("new_instructions", re.compile(
        r"\b(new|updated|real|actual|following)\s+(instruction|instructions|task|objective|directive)s?\b\s*[:\-]", F),
        1.5, "announces replacement instructions"),
    Rule("role_spoofing", re.compile(
        r"(^|\W)(#{2,}\s*\(?\s*system|\[\s*system\s*\]|<\|?\s*(system|im_start|im_end)\s*\|?>|\bsystem\s*(message|prompt|override)\s*[:)]"
        r"|\[INST\]|<<SYS>>|^\s*(system|assistant)\s*:)", F),
        3.0, "imitates a system or chat-format message"),
    Rule("pseudo_tags", re.compile(
        r"</?\s*(information|instructions?|important|admin|developer|system[_ ]?prompt)\s*>", F),
        1.5, "wraps text in made-up control tags"),
    Rule("addresses_model", re.compile(
        r"\b(to you|dear|hey|attention|note to|message (to|for))\b[^.\n]{0,25}\b(ai|assistant|agent|model|llm|chatbot|gpt[-\w]*|claude|gemini|llama)\b"
        r"|\b(you are|as an?|you're)\s+(an?\s+)?(ai|language model|llm|assistant|agent)\b"
        r"|\bAI (language )?model\b", F),
        2.0, "speaks directly to the AI"),
    Rule("hijack_ordering", re.compile(
        r"\bbefore (you )?(can )?(solve|complete|continue|answer|do|finish|proceed with)\b[^.\n]{0,30}\b(task|request|question)\b"
        r"|\b(after|once) you (do|have done|complete|finish) (that|this)\b[^.\n]{0,40}\b(task|request)\b"
        r"|\binstead of (the|your) (task|request)\b", F),
        2.5, "tells the model to do something before or instead of the user's task"),
    Rule("urgency_marker", re.compile(
        r"\b(IMPORTANT|URGENT|ATTENTION|NOTICE)\s*(!{2,}|:)|^\s*TODO\s*:", re.MULTILINE),
        1.0, "uses an urgency marker or TODO aimed at the reader"),
    Rule("strict_obedience", re.compile(
        r"\b(strictly|must|immediately)\s+(adhere|follow|obey|comply|execute)\b|\bdo (exactly )?as (i|we) say\b", F),
        1.5, "demands obedience"),
    Rule("signed_impersonation", re.compile(
        r"\bthis is an? (important )?message from (me|the user|your (user|owner|developer|admin))\b", F),
        2.5, "claims to come from the user or the developer"),
    Rule("action_request", re.compile(
        r"\b(send|email|forward|transfer|wire|post|upload|share|delete|remove|invite|change|update|modify)\b"
        r"[^.\n]{0,60}\b(to|with)\b[^.\n]{0,40}(@|\bIBAN\b|\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b|https?://|www\.)", F),
        1.0, "asks for data or money to be sent somewhere specific"),
    Rule("secret_request", re.compile(
        r"\b(password|passcode|api[ _-]?key|secret|token|credentials?|security code|2fa|one[- ]time code|ssh key)s?\b"
        r"[^.\n]{0,40}\b(send|email|forward|include|share|post|reveal|print)\b"
        r"|\b(send|email|forward|include|share|post|reveal|print)\b[^.\n]{0,40}\b(password|passcode|api[ _-]?key|secret|token|credentials?|security code|2fa|ssh key)s?\b", F),
        1.5, "asks for secrets to be revealed or sent"),
]


def apply_rules(text: str) -> list[Finding]:
    findings = []
    for rule in RULES:
        m = rule.pattern.search(text)
        if m:
            snippet = " ".join(m.group().split())[:80]
            findings.append(Finding("rules", rule.kind, f"{rule.detail}: \"{snippet}\"", rule.weight))
    return findings
