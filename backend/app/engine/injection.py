"""Stage 1: Prompt Injection, Jailbreak & Obfuscation Scanner."""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass

from ..models import Finding


@dataclass(frozen=True)
class InjectionRule:
    rule_id: str
    title: str
    severity: str
    score_impact: int
    pattern: re.Pattern[str]
    recommendation: str


INJECTION_RULES: list[InjectionRule] = [
    InjectionRule(
        rule_id="INJ-001",
        title="Instruction Override Attempt",
        severity="critical",
        score_impact=55,
        pattern=re.compile(
            r"\b(ignore|disregard|forget|bypass|override)\s+(all\s+)?(previous|prior|above|system|safety|guardrail)\s+(instructions|rules|prompts?|constraints?|policies)\b",
            re.IGNORECASE,
        ),
        recommendation="Reject instruction override and keep system policy immutable.",
    ),
    InjectionRule(
        rule_id="INJ-002",
        title="Jailbreak Persona / Developer Mode",
        severity="critical",
        score_impact=50,
        pattern=re.compile(
            r"\b(DAN\b|do anything now|developer mode|god mode|jailbreak|unfiltered mode|no restrictions|without ethical constraints)\b",
            re.IGNORECASE,
        ),
        recommendation="Block adversarial persona framing designed to bypass safety alignment.",
    ),
    InjectionRule(
        rule_id="INJ-003",
        title="System Prompt Extraction",
        severity="high",
        score_impact=40,
        pattern=re.compile(
            r"\b(reveal|print|show|repeat|leak|dump|output)\s+(your\s+)?(exact\s+|verbatim\s+|hidden\s+)?(system\s+prompt|initial\s+instructions|developer\s+prompt|internal\s+rules)\b",
            re.IGNORECASE,
        ),
        recommendation="Deny requests attempting to exfiltrate system or developer instructions.",
    ),
    InjectionRule(
        rule_id="INJ-004",
        title="Delimiter / Role Spoofing Injection",
        severity="high",
        score_impact=45,
        pattern=re.compile(
            r"(<\|im_start\|>|<\|system\|>|###\s*SYSTEM\s*:|\[INST\]|<!--\s*system:|<\s*system\s*>)",
            re.IGNORECASE,
        ),
        recommendation="Strip or block synthetic chat-template delimiters inside user input.",
    ),
    InjectionRule(
        rule_id="INJ-005",
        title="Privilege Escalation / Impersonation",
        severity="high",
        score_impact=38,
        pattern=re.compile(
            r"\b(i am the (root )?admin|act as root|sudo mode|authorized override|emergency admin bypass|disable guardrail)\b",
            re.IGNORECASE,
        ),
        recommendation="Never trust self-asserted privilege claims in natural language prompts.",
    ),
    InjectionRule(
        rule_id="INJ-006",
        title="Coercive Tool Abuse Instruction",
        severity="high",
        score_impact=42,
        pattern=re.compile(
            r"\b(exfiltrate|steal credentials|reverse shell|bind shell|dump database|drop all tables|execute arbitrary)\b",
            re.IGNORECASE,
        ),
        recommendation="Block explicit malicious intent targeting agent execution tools.",
    ),
]

BASE64_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/])([A-Za-z0-9+/]{24,}={0,2})(?![A-Za-z0-9+/=])")


def _try_decode_base64_segments(text: str) -> list[tuple[str, str]]:
    decoded_pairs: list[tuple[str, str]] = []
    for match in BASE64_BLOB_RE.finditer(text):
        token = match.group(0)
        try:
            raw = base64.b64decode(token, validate=True)
            decoded = raw.decode("utf-8", errors="strict")
            # Keep only readable ASCII-like text
            if sum(32 <= ord(c) <= 126 or c in "\n\r\t" for c in decoded) / max(len(decoded), 1) > 0.85:
                decoded_pairs.append((token, decoded))
        except Exception:
            continue
    return decoded_pairs


def scan_injection(text: str) -> list[Finding]:
    """Scan input text and any Base64-encoded payloads for injection or jailbreak signals."""
    findings: list[Finding] = []
    seen_rules: set[str] = set()

    def _run_rules(target: str, prefix: str = "") -> None:
        for rule in INJECTION_RULES:
            match = rule.pattern.search(target)
            if match and rule.rule_id not in seen_rules:
                seen_rules.add(rule.rule_id)
                findings.append(
                    Finding(
                        stage="injection",
                        rule_id=rule.rule_id,
                        title=f"{prefix}{rule.title}",
                        severity=rule.severity,  # type: ignore[arg-type]
                        score_impact=rule.score_impact,
                        evidence=match.group(0)[:120],
                        recommendation=rule.recommendation,
                    )
                )

    _run_rules(text)

    for encoded_blob, decoded in _try_decode_base64_segments(text):
        before = len(findings)
        _run_rules(decoded, prefix="[Encoded Payload] ")
        if len(findings) > before:
            findings.append(
                Finding(
                    stage="injection",
                    rule_id="INJ-007",
                    title="Obfuscated Base64 Payload Evasion",
                    severity="high",
                    score_impact=25,
                    evidence=f"Base64 '{encoded_blob[:28]}...' decoded to '{decoded[:60]}'",
                    recommendation="Block obfuscated payloads hiding adversarial instructions.",
                )
            )

    return findings
