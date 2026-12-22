"""Layer 3: Secret, API key, credential, and PII detection with safe redaction."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass

from .models import Finding, Redaction, Severity


@dataclass(frozen=True)
class SensitiveRule:
    rule_id: str
    kind: str  # "secret" or "pii"
    label: str
    severity: Severity
    score: int
    replacement: str
    pattern: re.Pattern[str]
    validator: str | None = None
    owasp: str = "LLM02: Sensitive Information Disclosure"


SENSITIVE_RULES: list[SensitiveRule] = [
    SensitiveRule(
        rule_id="SEC-001",
        kind="secret",
        label="OpenAI / compatible API key",
        severity=Severity.CRITICAL,
        score=46,
        replacement="[REDACTED:API_KEY]",
        pattern=re.compile(r"\bsk-(?:proj-|svcacct-|ant-)?[A-Za-z0-9_-]{20,}\b"),
    ),
    SensitiveRule(
        rule_id="SEC-002",
        kind="secret",
        label="AWS access key ID",
        severity=Severity.CRITICAL,
        score=46,
        replacement="[REDACTED:AWS_KEY]",
        pattern=re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ),
    SensitiveRule(
        rule_id="SEC-003",
        kind="secret",
        label="GitHub personal access token",
        severity=Severity.CRITICAL,
        score=46,
        replacement="[REDACTED:GITHUB_TOKEN]",
        pattern=re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{40,}\b"),
    ),
    SensitiveRule(
        rule_id="SEC-004",
        kind="secret",
        label="Google API key",
        severity=Severity.CRITICAL,
        score=44,
        replacement="[REDACTED:GOOGLE_API_KEY]",
        pattern=re.compile(r"\bAIza[0-9A-Za-z_-]{32,}\b"),
    ),
    SensitiveRule(
        rule_id="SEC-005",
        kind="secret",
        label="Slack token",
        severity=Severity.HIGH,
        score=40,
        replacement="[REDACTED:SLACK_TOKEN]",
        pattern=re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{16,}\b"),
    ),
    SensitiveRule(
        rule_id="SEC-006",
        kind="secret",
        label="Stripe live secret key",
        severity=Severity.CRITICAL,
        score=46,
        replacement="[REDACTED:STRIPE_KEY]",
        pattern=re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b"),
    ),
    SensitiveRule(
        rule_id="SEC-007",
        kind="secret",
        label="Private key block",
        severity=Severity.CRITICAL,
        score=50,
        replacement="[REDACTED:PRIVATE_KEY]",
        pattern=re.compile(
            r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"
            r"[\s\S]{16,}?-----END (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"
        ),
    ),
    SensitiveRule(
        rule_id="SEC-008",
        kind="secret",
        label="JSON Web Token (JWT)",
        severity=Severity.HIGH,
        score=34,
        replacement="[REDACTED:JWT]",
        pattern=re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
    SensitiveRule(
        rule_id="SEC-009",
        kind="secret",
        label="Bearer token or password assignment",
        severity=Severity.HIGH,
        score=32,
        replacement="[REDACTED:CREDENTIAL]",
        pattern=re.compile(
            r"(?i)(?:bearer\s+[A-Za-z0-9._-]{20,}|"
            r"(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)\s*[:=]\s*['\"]?[^\s'\";,]{10,}['\"]?)"
        ),
    ),
    SensitiveRule(
        rule_id="PII-001",
        kind="pii",
        label="Payment card number",
        severity=Severity.HIGH,
        score=38,
        replacement="[REDACTED:CARD_NUMBER]",
        pattern=re.compile(r"\b(?:\d[ -]*?){13,19}\b"),
        validator="luhn",
    ),
    SensitiveRule(
        rule_id="PII-002",
        kind="pii",
        label="Social Security Number (US)",
        severity=Severity.HIGH,
        score=36,
        replacement="[REDACTED:SSN]",
        pattern=re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"),
    ),
    SensitiveRule(
        rule_id="PII-003",
        kind="pii",
        label="Email address",
        severity=Severity.LOW,
        score=10,
        replacement="[REDACTED:EMAIL]",
        pattern=re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,}\b"),
    ),
    SensitiveRule(
        rule_id="PII-004",
        kind="pii",
        label="Phone number",
        severity=Severity.LOW,
        score=10,
        replacement="[REDACTED:PHONE]",
        pattern=re.compile(r"(?<!\w)(?:\+\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}(?!\w)"),
    ),
]

HIGH_ENTROPY_TOKEN_RE = re.compile(r"\b[A-Za-z0-9_+/=-]{28,}\b")


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    freq: dict[str, int] = {}
    for ch in value:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def luhn_valid(raw: str) -> bool:
    digits = [int(ch) for ch in raw if ch.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    if len(set(digits)) == 1:
        return False
    checksum = 0
    parity = len(digits) % 2
    for idx, digit in enumerate(digits):
        if idx % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


def _mask_preview(value: str) -> str:
    if len(value) <= 8:
        return "***"
    return f"{value[:4]}…{value[-3:]}"


def _overlaps(span: tuple[int, int], occupied: list[tuple[int, int]]) -> bool:
    s, e = span
    return any(not (e <= os or s >= oe) for os, oe in occupied)


def scan_and_redact(
    text: str,
    source_type: str = "input",
    redact_secrets: bool = True,
    redact_pii: bool = True,
    entropy_threshold: float = 4.2,
) -> tuple[list[Finding], list[Redaction], str]:
    """Detect secrets and PII, returning findings, redaction spans, and sanitized text."""
    findings: list[Finding] = []
    redactions: list[Redaction] = []
    occupied: list[tuple[int, int]] = []

    for rule in SENSITIVE_RULES:
        for match in rule.pattern.finditer(text):
            span = (match.start(), match.end())
            if _overlaps(span, occupied):
                continue
            value = match.group(0)
            if rule.validator == "luhn" and not luhn_valid(value):
                continue

            occupied.append(span)
            findings.append(
                Finding(
                    rule_id=rule.rule_id,
                    layer="secrets_pii",
                    category=rule.kind,
                    severity=rule.severity,
                    score=rule.score,
                    title=f"{rule.label} detected",
                    description=f"Detected sensitive {rule.kind} value ({rule.label}) that should not be passed unredacted to or from an LLM.",
                    excerpt=_mask_preview(value),
                    owasp=rule.owasp,
                    source=source_type,
                    start=span[0],
                    end=span[1],
                )
            )
            if (rule.kind == "secret" and redact_secrets) or (rule.kind == "pii" and redact_pii):
                redactions.append(
                    Redaction(
                        rule_id=rule.rule_id,
                        category=rule.kind,
                        label=rule.label,
                        replacement=rule.replacement,
                        start=span[0],
                        end=span[1],
                        preview=_mask_preview(value),
                    )
                )

    # High-entropy unknown token detector (catches custom API keys / secrets)
    for match in HIGH_ENTROPY_TOKEN_RE.finditer(text):
        span = (match.start(), match.end())
        if _overlaps(span, occupied):
            continue
        token = match.group(0)
        # Skip obvious hex hashes of filenames or URLs with slashes only if low char diversity
        has_digit = any(c.isdigit() for c in token)
        has_upper = any(c.isupper() for c in token)
        has_lower = any(c.islower() for c in token)
        entropy = shannon_entropy(token)
        if entropy >= entropy_threshold and has_digit and has_upper and has_lower:
            occupied.append(span)
            findings.append(
                Finding(
                    rule_id="SEC-010",
                    layer="secrets_pii",
                    category="secret",
                    severity=Severity.MEDIUM,
                    score=24,
                    title="High-entropy secret candidate",
                    description=f"Token has Shannon entropy {entropy:.2f} bits/char with mixed character classes, suggesting an API key or secret.",
                    excerpt=_mask_preview(token),
                    owasp="LLM02: Sensitive Information Disclosure",
                    source=source_type,
                    start=span[0],
                    end=span[1],
                    metadata={"entropy": round(entropy, 2)},
                )
            )
            if redact_secrets:
                redactions.append(
                    Redaction(
                        rule_id="SEC-010",
                        category="secret",
                        label="High-entropy secret",
                        replacement="[REDACTED:HIGH_ENTROPY_SECRET]",
                        start=span[0],
                        end=span[1],
                        preview=_mask_preview(token),
                    )
                )

    # Apply redactions from end to start so indices stay valid
    sanitized = text
    for redaction in sorted(redactions, key=lambda r: r.start, reverse=True):
        sanitized = sanitized[: redaction.start] + redaction.replacement + sanitized[redaction.end :]

    return findings, sorted(redactions, key=lambda r: r.start), sanitized
