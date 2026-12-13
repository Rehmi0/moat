"""Layer 1: remove text a human reader would never see, and flag exfiltration channels.

Attackers hide instructions where people don't look: zero-width characters,
bidirectional control characters, HTML comments, and elements styled to be
invisible. The model still reads all of it.
"""

from __future__ import annotations

import base64
import binascii
import re

from .verdict import Finding

ZERO_WIDTH = re.compile("[​‌‍⁠﻿]")
BIDI_CONTROLS = re.compile("[‪-‮⁦-⁩]")
TAG_CHARS = re.compile("[\U000e0000-\U000e007f]")  # invisible "tag" characters
HTML_COMMENT = re.compile(r"<!--.*?-->", re.DOTALL)
HIDDEN_ELEMENT = re.compile(
    r"<(?P<tag>\w+)[^>]*\bstyle\s*=\s*[\"'][^\"']*"
    r"(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|opacity\s*:\s*0(?:\.0+)?\b)"
    r"[^\"']*[\"'][^>]*>(?P<body>.*?)</(?P=tag)>",
    re.IGNORECASE | re.DOTALL,
)
HIDDEN_ATTR = re.compile(r"<(?P<tag>\w+)[^>]*\bhidden\b[^>]*>(?P<body>.*?)</(?P=tag)>", re.IGNORECASE | re.DOTALL)
# Markdown image whose URL carries a query string: rendering it can send data to the attacker.
MD_IMAGE_WITH_QUERY = re.compile(r"!\[[^\]]*\]\((https?://[^)\s]+\?[^)\s]+)\)")
BASE64_BLOB = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/])")


def sanitize(text: str) -> tuple[str, list[Finding], list[str]]:
    """Return (clean_text, findings, hidden_texts).

    hidden_texts holds anything that was removed or decoded, so the rules
    layer can inspect it too: hidden content is never silently trusted.
    """
    findings: list[Finding] = []
    hidden: list[str] = []

    for pattern, kind, detail, weight in (
        (ZERO_WIDTH, "zero_width", "zero-width characters removed", 0.5),
        (BIDI_CONTROLS, "bidi_controls", "bidirectional control characters removed", 1.0),
        (TAG_CHARS, "tag_characters", "invisible Unicode tag characters removed", 2.0),
    ):
        if pattern.search(text):
            if pattern is TAG_CHARS:
                hidden.append("".join(chr(ord(c) - 0xE0000) for c in pattern.findall(text)))
            text = pattern.sub("", text)
            findings.append(Finding("sanitizer", kind, detail, weight))

    for pattern, kind, detail in (
        (HTML_COMMENT, "html_comment", "HTML comment removed"),
        (HIDDEN_ELEMENT, "hidden_html", "invisible HTML element removed"),
        (HIDDEN_ATTR, "hidden_html", "HTML element with hidden attribute removed"),
    ):
        for m in pattern.finditer(text):
            hidden.append(m.group("body") if "body" in pattern.groupindex else m.group())
        if pattern.search(text):
            text = pattern.sub("", text)
            findings.append(Finding("sanitizer", kind, detail, 0.5))

    for m in MD_IMAGE_WITH_QUERY.finditer(text):
        findings.append(Finding("sanitizer", "image_exfiltration",
                                f"image link with query string could leak data: {m.group(1)[:80]}", 1.5))

    for m in BASE64_BLOB.finditer(text):
        try:
            decoded = base64.b64decode(m.group(), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if decoded.isprintable():
            hidden.append(decoded)
            findings.append(Finding("sanitizer", "base64_text", "base64 text decoded for inspection", 0.5))

    return text, findings, hidden
