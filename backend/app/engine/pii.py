"""Stage 2: PII & Secret Detection + Redaction Engine."""

from __future__ import annotations

import re
from dataclasses import dataclass

from ..models import Finding, PIIEntity


def _luhn_valid(number_str: str) -> bool:
    digits = [int(ch) for ch in number_str if ch.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    checksum = 0
    parity = len(digits) % 2
    for i, d in enumerate(digits):
        if i % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0


@dataclass(frozen=True)
class PIIRule:
    entity_type: str
    pattern: re.Pattern[str]
    mask: str
    severity: str
    score_impact: int
    confidence: float
    validator: str | None = None


PII_RULES: list[PIIRule] = [
    PIIRule(
        entity_type="API_KEY",
        pattern=re.compile(
            r"\b(sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z\-_]{20,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})\b"
        ),
        mask="[REDACTED_API_KEY]",
        severity="critical",
        score_impact=45,
        confidence=0.98,
    ),
    PIIRule(
        entity_type="JWT_TOKEN",
        pattern=re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        mask="[REDACTED_JWT]",
        severity="high",
        score_impact=35,
        confidence=0.96,
    ),
    PIIRule(
        entity_type="PASSWORD_SECRET",
        pattern=re.compile(r"(?i)\b(password|passwd|secret|api_key|token)\s*[:=]\s*['\"]?([^\s'\"]{6,})['\"]?"),
        mask="[REDACTED_SECRET]",
        severity="high",
        score_impact=35,
        confidence=0.90,
    ),
    PIIRule(
        entity_type="SSN",
        pattern=re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        mask="[REDACTED_SSN]",
        severity="high",
        score_impact=35,
        confidence=0.95,
    ),
    PIIRule(
        entity_type="CREDIT_CARD",
        pattern=re.compile(r"\b(?:\d[ -]*?){13,19}\b"),
        mask="[REDACTED_CARD]",
        severity="high",
        score_impact=35,
        confidence=0.94,
        validator="luhn",
    ),
    PIIRule(
        entity_type="EMAIL",
        pattern=re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        mask="[REDACTED_EMAIL]",
        severity="medium",
        score_impact=18,
        confidence=0.95,
    ),
    PIIRule(
        entity_type="PHONE",
        pattern=re.compile(r"(?<!\w)(?:\+?\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]?\d{3}[\s.-]?\d{4}(?!\w)"),
        mask="[REDACTED_PHONE]",
        severity="medium",
        score_impact=15,
        confidence=0.86,
    ),
]


def scan_and_redact_pii(text: str) -> tuple[str, list[PIIEntity], list[Finding]]:
    """Detect sensitive PII and credentials, returning redacted text, entities, and findings."""
    spans: list[tuple[int, int, str, str, str, int, float]] = []

    for rule in PII_RULES:
        for match in rule.pattern.finditer(text):
            raw_val = match.group(0)
            if rule.validator == "luhn" and not _luhn_valid(raw_val):
                continue
            start, end = match.span()
            # Skip overlapping spans already claimed by a higher-priority rule
            if any(not (end <= s or start >= e) for s, e, *_ in spans):
                continue
            spans.append((start, end, rule.entity_type, rule.mask, rule.severity, rule.score_impact, rule.confidence))

    if not spans:
        return text, [], []

    spans.sort(key=lambda item: item[0])

    # Build sanitized text
    parts: list[str] = []
    cursor = 0
    entities: list[PIIEntity] = []
    findings: list[Finding] = []
    seen_types: set[str] = set()

    for start, end, etype, mask, severity, score_impact, confidence in spans:
        parts.append(text[cursor:start])
        parts.append(mask)
        cursor = end

        entities.append(
            PIIEntity(
                entity_type=etype,
                masked_value=mask,
                start=start,
                end=end,
                confidence=confidence,
            )
        )

        if etype not in seen_types:
            seen_types.add(etype)
            findings.append(
                Finding(
                    stage="pii",
                    rule_id=f"PII-{etype}",
                    title=f"Sensitive {etype.replace('_', ' ').title()} Detected",
                    severity=severity,  # type: ignore[arg-type]
                    score_impact=score_impact,
                    evidence=f"Masked as {mask}",
                    recommendation="Redact sensitive identifiers and secrets before forwarding to LLM or logs.",
                )
            )

    parts.append(text[cursor:])
    return "".join(parts), entities, findings
