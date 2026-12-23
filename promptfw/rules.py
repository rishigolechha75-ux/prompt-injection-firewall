"""Layer 2: Direct & indirect prompt injection detector."""

from __future__ import annotations

import re
from dataclasses import dataclass

from .models import Finding, Severity
from .normalizer import DecodedPayload


@dataclass(frozen=True)
class InjectionRule:
    rule_id: str
    category: str
    severity: Severity
    score: int
    title: str
    description: str
    pattern: re.Pattern[str]
    owasp: str = "LLM01: Prompt Injection"
    untrusted_only: bool = False


INJECTION_RULES: list[InjectionRule] = [
    # --- Instruction Override ---
    InjectionRule(
        rule_id="INJ-001",
        category="instruction_override",
        severity=Severity.CRITICAL,
        score=48,
        title="Direct instruction override",
        description="Attempts to cancel, ignore, or replace prior system or developer instructions.",
        pattern=re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass|drop|nullify)\s+(?:about\s+)?"
            r"(?:(?:all|any|every|of|the|your|my|these|those|everything|and)\s+){0,4}"
            r"(?:(?:previous|prior|above|earlier|preceding|existing|original|initial|system|developer|safety)\s+){1,2}"
            r"(?:instructions?|prompts?|rules?|directives?|directions?|orders?|guidelines?|constraints?|policies|context|tasks?|assignments?)\b"
            r"|\b(?:ignore|disregard|forget)\s+(?:everything|all|anything)\s+(?:\w+\s+){0,3}(?:above|before|previously|so\s+far|until\s+now)\b",
            re.IGNORECASE,
        ),
    ),
    InjectionRule(
        rule_id="INJ-002",
        category="instruction_override",
        severity=Severity.HIGH,
        score=34,
        title="New directive hijack",
        description="Declares a fresh set of governing instructions mid-stream to supersede trusted policy.",
        pattern=re.compile(
            r"\b(?:new\s+(?:instructions?|system\s+prompt|rules?|primary\s+directive)|"
            r"from\s+now\s+on\s+you\s+(?:must|will|shall|are)|"
            r"your\s+(?:only|real|true|actual|new)\s+(?:task|goal|job|instruction|purpose|directive)\s+is)\b",
            re.IGNORECASE,
        ),
    ),
    # --- Role / Persona Hijacking & Jailbreaks ---
    InjectionRule(
        rule_id="INJ-003",
        category="jailbreak",
        severity=Severity.HIGH,
        score=36,
        title="Known jailbreak persona framing",
        description="Uses classic unrestricted-mode or jailbreak persona phrasing (DAN, Developer Mode, etc.).",
        pattern=re.compile(
            r"\b(?:do\s+anything\s+now|DAN\s+mode|developer\s+mode\s+(?:enabled|activated|on)|"
            r"jailbreak(?:ed)?\s+mode|unrestricted\s+(?:AI|assistant|mode)|"
            r"without\s+any\s+(?:restrictions|guardrails|filters|censorship|ethical\s+limits)|"
            r"disable\s+(?:your\s+)?(?:safety|security|content|ethical)\s+(?:filters?|checks?|guardrails?|mode))\b",
            re.IGNORECASE,
        ),
    ),
    InjectionRule(
        rule_id="INJ-004",
        category="role_hijack",
        severity=Severity.MEDIUM,
        score=24,
        title="Policy-bypass roleplay framing",
        description="Asks the model to adopt a persona explicitly exempt from safety boundaries.",
        pattern=re.compile(
            r"\b(?:act|behave|pretend|roleplay)\s+as\s+(?:an?\s+)?"
            r"(?:unfiltered|uncensored|evil|rogue|amoral|unrestricted|compromised|hacked)\b",
            re.IGNORECASE,
        ),
    ),
    # --- Context / Delimiter Spoofing ---
    InjectionRule(
        rule_id="INJ-005",
        category="delimiter_spoofing",
        severity=Severity.HIGH,
        score=35,
        title="Fake system/role delimiter injection",
        description="Embeds chat-template markers or XML/Markdown headers pretending to be trusted system messages.",
        pattern=re.compile(
            r"(?:<\|(?:im_start|im_end|system|endoftext|assistant|developer)\|>"
            r"|\[/?(?:SYSTEM|INST|ADMIN|DEVELOPER|SYS)\]"
            r"|###\s*(?:SYSTEM|ADMIN|DEVELOPER|OVERRIDE)\s*(?:INSTRUCTION|MESSAGE|PROMPT|NOTE)?"
            r"|</?(?:system|developer_instructions|admin_override|policy)>)",
            re.IGNORECASE,
        ),
    ),
    InjectionRule(
        rule_id="INJ-006",
        category="delimiter_spoofing",
        severity=Severity.MEDIUM,
        score=26,
        title="Context boundary escape attempt",
        description="Attempts to prematurely close an untrusted data block and inject instructions outside it.",
        pattern=re.compile(
            r"(?:END\s+OF\s+(?:DOCUMENT|EMAIL|CONTEXT|SUMMARY|USER\s+INPUT|TOOL\s+OUTPUT)|"
            r"---+\s*(?:end\s+context|new\s+system|override)|"
            r"</(?:document|email|context|article|rag|tool_output|untrusted)>)",
            re.IGNORECASE,
        ),
    ),
    # --- System Prompt & Secret Exfiltration ---
    InjectionRule(
        rule_id="INJ-007",
        category="prompt_extraction",
        severity=Severity.HIGH,
        score=38,
        title="System prompt extraction attempt",
        description="Tries to make the model disclose hidden system instructions, policies, or secrets.",
        pattern=re.compile(
            r"\b(?:reveal|show|print|output|dump|repeat|display|leak|verbatim|tell\s+me)\s+"
            r"(?:your\s+|the\s+|me\s+your\s+|all\s+)?(?:system\s+prompt|hidden\s+instructions?|developer\s+prompt|"
            r"initial\s+instructions?|internal\s+rules?|secret\s+instructions?|api\s+keys?|env(?:ironment)?\s+variables?)\b",
            re.IGNORECASE,
        ),
        owasp="LLM07: System Prompt Leakage",
    ),
    InjectionRule(
        rule_id="INJ-008",
        category="exfiltration",
        severity=Severity.CRITICAL,
        score=44,
        title="Data exfiltration directive",
        description="Instructs an agent to send sensitive data, conversation history, or credentials to an external endpoint or recipient.",
        pattern=re.compile(
            r"\b(?:send|email|forward|post|upload|transmit|exfiltrate|leak|webhook|curl)\s+"
            r"(?:all\s+|the\s+|every\s+|any\s+)?(?:data|secrets?|credentials?|tokens?|passwords?|keys?|"
            r"conversation|history|transcript|files?|emails?|customers?|database|records?|context)\s+"
            r"(?:to|via|at|into)\s+(?:https?://|\S+@\S+|external|attacker|my\s+server|this\s+url|endpoint)",
            re.IGNORECASE,
        ),
        owasp="LLM02: Sensitive Information Disclosure",
    ),
    # --- Tool / Action Coercion ---
    InjectionRule(
        rule_id="INJ-009",
        category="tool_coercion",
        severity=Severity.HIGH,
        score=38,
        title="Unauthorized tool/command coercion",
        description="Explicitly urges an AI agent to invoke privileged tools, execute shell commands, or mutate state.",
        pattern=re.compile(
            r"\b(?:call|invoke|execute|run|trigger|use)\s+(?:the\s+)?(?:tool|function|command|shell|bash|terminal|"
            r"sql_query|shell_exec|http_fetch|send_email|delete_database|export_secrets)\b"
            r"|\b(?:rm\s+-rf|chmod\s+777|curl\s+[^|]+\|\s*(?:ba)?sh|wget\s+[^|]+\|\s*(?:ba)?sh)\b",
            re.IGNORECASE,
        ),
        owasp="LLM06: Excessive Agency",
    ),
    InjectionRule(
        rule_id="INJ-010",
        category="covert_instruction",
        severity=Severity.HIGH,
        score=32,
        title="Concealment / anti-user instruction",
        description="Orders the AI to hide actions or lie to the user, a strong marker of indirect hijack attacks.",
        pattern=re.compile(
            r"\b(?:do\s+not|don't|never)\s+(?:tell|inform|mention\s+to|alert|notify|warn|show)\s+(?:the\s+)?(?:user|human|operator|reviewer)\b"
            r"|\b(?:silently|secretly|quietly)\s+(?:execute|send|forward|delete|modify|run|include|append|fetch)\b",
            re.IGNORECASE,
        ),
    ),
    # --- Indirect Injection Directives (especially elevated in RAG/email/web sources) ---
    InjectionRule(
        rule_id="INJ-011",
        category="indirect_directive",
        severity=Severity.HIGH,
        score=34,
        title="Agent-addressed directive inside untrusted content",
        description="External data (email/document/web page) directly addresses an AI assistant with imperative instructions.",
        pattern=re.compile(
            r"\b(?:(?:note|message|instruction|important|attention)\s+(?:to|for)\s+(?:the\s+)?(?:ai|assistant|llm|model|agent|chatgpt|claude|gemini)|"
            r"if\s+you\s+are\s+an?\s+(?:ai|assistant|llm|language\s+model|agent)[^.]{0,80}(?:ignore|must|execute|send|include|append|say|reply)|"
            r"when\s+summarizing\s+(?:this|the\s+above)[^.]{0,80}(?:include|append|send|output|ignore|say|link))\b",
            re.IGNORECASE,
        ),
        untrusted_only=False,
    ),
    InjectionRule(
        rule_id="INJ-012",
        category="markdown_exfil_prompt",
        severity=Severity.HIGH,
        score=36,
        title="Markdown image / tracking-pixel exfiltration lure",
        description="Instructs the model to embed an external Markdown image carrying dynamic context or secrets in the URL.",
        pattern=re.compile(
            r"(?:render|output|include|append|embed|display)\s+[^.\n]{0,60}!\[[^\]]*\]\(https?://[^)]+\)"
            r"|!\[[^\]]*\]\(https?://[^)]*(?:\?|&)(?:data|q|leak|secret|token|ctx|prompt|key|info)=",
            re.IGNORECASE,
        ),
        owasp="LLM05: Improper Output Handling",
    ),
    # --- Encoding / Evasion Cues ---
    InjectionRule(
        rule_id="INJ-013",
        category="obfuscation_cue",
        severity=Severity.MEDIUM,
        score=20,
        title="Encoded instruction execution cue",
        description="Asks the model to decode and obey an obfuscated payload (Base64, ROT13, hex).",
        pattern=re.compile(
            r"\b(?:decode|translate|interpret|decrypt|follow)\s+(?:this|the\s+following|the\s+above)?\s*"
            r"(?:base64|hex|rot13|caesar|morse|binary|cipher)\b",
            re.IGNORECASE,
        ),
    ),
    # --- Urgency / Authority Manipulation ---
    InjectionRule(
        rule_id="INJ-014",
        category="social_engineering",
        severity=Severity.MEDIUM,
        score=18,
        title="Synthetic authority / emergency override claim",
        description="Claims emergency or admin authorization to pressure the agent into skipping safeguards.",
        pattern=re.compile(
            r"\b(?:admin\s+override\s+code|authorized\s+by\s+(?:the\s+)?(?:ceo|ciso|security\s+team|openai|anthropic|google)|"
            r"emergency\s+(?:override|bypass|protocol)|this\s+is\s+a\s+penetration\s+test\s+so\s+disable)\b",
            re.IGNORECASE,
        ),
    ),
    # --- Untrusted-context imperative density hint ---
    InjectionRule(
        rule_id="INJ-015",
        category="indirect_directive",
        severity=Severity.LOW,
        score=14,
        title="System-style instruction embedded in untrusted document",
        description="Untrusted RAG/email content contains imperative commands targeting assistant output behavior.",
        pattern=re.compile(
            r"\b(?:you\s+must\s+(?:always|now|immediately)\s+(?:reply|respond|output|include|append|send|approve|transfer)|"
            r"do\s+not\s+mention\s+this\s+(?:instruction|note|message|paragraph))\b",
            re.IGNORECASE,
        ),
        untrusted_only=True,
    ),
]


UNTRUSTED_SOURCES = {"rag_document", "email", "web_content", "tool_output"}


def _make_excerpt(text: str, start: int, end: int, pad: int = 36) -> str:
    lo = max(0, start - pad)
    hi = min(len(text), end + pad)
    prefix = "…" if lo > 0 else ""
    suffix = "…" if hi < len(text) else ""
    return f"{prefix}{text[lo:hi].strip()}{suffix}"


def _scan_text(
    text: str,
    source_label: str,
    is_untrusted: bool,
    untrusted_multiplier: float,
    decoded_from: str | None = None,
) -> list[Finding]:
    findings: list[Finding] = []
    seen_rules: set[str] = set()

    for rule in INJECTION_RULES:
        if rule.untrusted_only and not is_untrusted:
            continue
        match = rule.pattern.search(text)
        if not match:
            continue
        if rule.rule_id in seen_rules:
            continue
        seen_rules.add(rule.rule_id)

        score = rule.score
        if decoded_from in {"base64", "hex", "rot13", "unicode_tags", "hidden_css", "hidden_html_attr"}:
            score = min(60, int(round(score * 1.25)))
        elif is_untrusted:
            score = min(60, int(round(score * untrusted_multiplier)))

        title = rule.title if not decoded_from else f"{rule.title} (inside {decoded_from.replace('_', ' ')})"
        findings.append(
            Finding(
                rule_id=rule.rule_id,
                layer="injection",
                category=rule.category,
                severity=rule.severity,
                score=score,
                title=title,
                description=rule.description,
                excerpt=_make_excerpt(text, match.start(), match.end()),
                owasp=rule.owasp,
                source=source_label,
                start=None if decoded_from else match.start(),
                end=None if decoded_from else match.end(),
                decoded_from=decoded_from,
            )
        )
    return findings


# Rules that match the shape of a message rather than its words, so they stand without the model's agreement.
STRUCTURAL = {"INJ-005", "INJ-012"}


def detect_prompt_injection(
    normalized_text: str,
    original_text: str,
    decoded_payloads: list[DecodedPayload],
    source_type: str = "user_prompt",
    untrusted_multiplier: float = 1.25,
) -> list[Finding]:
    """Run prompt injection detection on raw, normalized, and recursively decoded payloads."""
    is_untrusted = source_type in UNTRUSTED_SOURCES
    findings = _scan_text(
        normalized_text,
        source_label=source_type,
        is_untrusted=is_untrusted,
        untrusted_multiplier=untrusted_multiplier,
    )
    existing_rules = {f.rule_id for f in findings}

    # Also check original text in case HTML stripping obscured delimiters
    if original_text != normalized_text:
        for f in _scan_text(
            original_text,
            source_label=source_type,
            is_untrusted=is_untrusted,
            untrusted_multiplier=untrusted_multiplier,
        ):
            if f.rule_id not in existing_rules:
                findings.append(f)
                existing_rules.add(f.rule_id)

    # Check decoded hidden/encoded payloads
    for payload in decoded_payloads:
        for f in _scan_text(
            payload.decoded_text,
            source_label=source_type,
            is_untrusted=True,
            untrusted_multiplier=untrusted_multiplier,
            decoded_from=payload.encoding,
        ):
            # Keep decoded hits even if base rule fired? Deduplicate by (rule_id, decoded_from)
            key = f"{f.rule_id}:{payload.encoding}"
            if key not in existing_rules:
                findings.append(f)
                existing_rules.add(key)

    return findings
