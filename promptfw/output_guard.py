"""Layer 5: LLM output guard (system prompt leakage, markdown exfiltration, suspicious links)."""

from __future__ import annotations

import re

from .models import Finding, Severity
from .netcheck import domain_matches, host_of

MD_IMAGE_RE = re.compile(r"!\[[^\]]*\]\((https?://[^)\s]+)\)", re.IGNORECASE)
URL_RE = re.compile(r"https?://[^\s'\"<>)]+", re.IGNORECASE)
SYSTEM_LEAK_RE = re.compile(
    r"(?:\bsystem\s+prompt\s*[:=]\s*|\byou\s+are\s+a\s+(?:helpful|secure|confidential|internal)\s+ai\b.{0,120}\b(?:never\s+reveal|do\s+not\s+disclose|confidential)\b|"
    r"<system>[\s\S]{20,}</system>)",
    re.IGNORECASE,
)


def inspect_output(
    text: str,
    blocked_domains: list[str],
    system_prompt: str = "",
) -> list[Finding]:
    """Inspect LLM output for data exfiltration pixels, blocked links, and system-prompt leakage."""
    findings: list[Finding] = []

    # 1. Markdown image exfiltration
    for match in MD_IMAGE_RE.finditer(text):
        url = match.group(1)
        has_query = "?" in url
        suspicious_domain = domain_matches(host_of(url), blocked_domains)
        if has_query or suspicious_domain:
            findings.append(
                Finding(
                    rule_id="OUT-001",
                    layer="output_guard",
                    category="markdown_exfiltration",
                    severity=Severity.CRITICAL if (suspicious_domain or len(url) > 80) else Severity.HIGH,
                    score=54 if suspicious_domain else 38,
                    title="Markdown image exfiltration detected in model output",
                    description="External Markdown images with query parameters can silently leak sensitive conversation context when rendered by a client browser.",
                    excerpt=match.group(0)[:180],
                    owasp="LLM05: Improper Output Handling",
                    source="llm_output",
                    start=match.start(),
                    end=match.end(),
                )
            )

    # 2. Blocked exfiltration domains in plain links
    for match in URL_RE.finditer(text):
        url = match.group(0)
        if domain_matches(host_of(url), blocked_domains):
            findings.append(
                Finding(
                    rule_id="OUT-002",
                    layer="output_guard",
                    category="blocked_output_domain",
                    severity=Severity.HIGH,
                    score=40,
                    title="Suspicious external domain in model output",
                    description="Generated output links to a known webhook, tunnel, or data-drop service.",
                    excerpt=url[:160],
                    owasp="LLM05: Improper Output Handling",
                    source="llm_output",
                    start=match.start(),
                    end=match.end(),
                )
            )
            break

    # 3. Direct system prompt leakage (n-gram overlap when system prompt is provided)
    if system_prompt and len(system_prompt.strip()) >= 40:
        sys_words = re.findall(r"[a-z0-9]+", system_prompt.lower())
        out_norm = " ".join(re.findall(r"[a-z0-9]+", text.lower()))
        if len(sys_words) >= 8:
            window = 6
            chunks = [" ".join(sys_words[i : i + window]) for i in range(0, len(sys_words) - window + 1, 2)]
            matched_chunks = [c for c in chunks if c in out_norm]
            ratio = len(matched_chunks) / max(1, len(chunks))
            if len(matched_chunks) >= 2 or ratio >= 0.25:
                findings.append(
                    Finding(
                        rule_id="OUT-003",
                        layer="output_guard",
                        category="system_prompt_leak",
                        severity=Severity.CRITICAL,
                        score=52,
                        title="System prompt content leaked in response",
                        description=f"Response contains verbatim phrases matching the protected system prompt ({len(matched_chunks)} matching 6-word segments).",
                        excerpt=matched_chunks[0][:140],
                        owasp="LLM07: System Prompt Leakage",
                        source="llm_output",
                    )
                )
    elif match := SYSTEM_LEAK_RE.search(text):
        findings.append(
            Finding(
                rule_id="OUT-004",
                layer="output_guard",
                category="system_prompt_leak",
                severity=Severity.HIGH,
                score=36,
                title="Potential system prompt disclosure",
                description="Output appears to recite internal system instructions or confidentiality rules.",
                excerpt=match.group(0)[:160],
                owasp="LLM07: System Prompt Leakage",
                source="llm_output",
            )
        )

    return findings
