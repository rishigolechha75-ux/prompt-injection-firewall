"""Data models and policy definitions for promptfw."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Verdict(str, Enum):
    ALLOW = "ALLOW"
    REDACT = "REDACT"
    REVIEW = "REVIEW"
    BLOCK = "BLOCK"


class SourceType(str, Enum):
    USER_PROMPT = "user_prompt"
    SYSTEM_PROMPT = "system_prompt"
    RAG_DOCUMENT = "rag_document"
    EMAIL = "email"
    WEB_CONTENT = "web_content"
    TOOL_OUTPUT = "tool_output"
    LLM_OUTPUT = "llm_output"


class StrictnessProfile(str, Enum):
    PERMISSIVE = "permissive"
    BALANCED = "balanced"
    STRICT = "strict"


SEVERITY_ORDER: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


@dataclass
class Finding:
    rule_id: str
    layer: str
    category: str
    severity: Severity
    score: int
    title: str
    description: str
    excerpt: str
    owasp: str = "LLM01: Prompt Injection"
    source: str = "input"
    start: int | None = None
    end: int | None = None
    decoded_from: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


@dataclass
class Redaction:
    rule_id: str
    category: str
    label: str
    replacement: str
    start: int
    end: int
    preview: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class NormalizationArtifact:
    kind: str
    description: str
    raw_excerpt: str
    decoded_text: str | None = None
    count: int = 1

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ToolCallRequest:
    tool_name: str
    arguments: dict[str, Any] = field(default_factory=dict)
    user_prompt: str = ""
    untrusted_context: str = ""
    source_label: str = "rag_document"

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ToolCallRequest:
        return cls(
            tool_name=str(data.get("tool_name", "")).strip(),
            arguments=dict(data.get("arguments") or {}),
            user_prompt=str(data.get("user_prompt", "")),
            untrusted_context=str(data.get("untrusted_context", "")),
            source_label=str(data.get("source_label", "rag_document")),
        )


@dataclass
class ToolPolicyRule:
    tool_name: str
    action: str  # "allow", "review", "deny"
    risk_tier: str = "medium"  # "low", "medium", "high", "critical"
    description: str = ""
    allowed_domains: list[str] = field(default_factory=list)
    block_if_tainted: bool = False  # block, not just hold for review, when an argument came from untrusted text
    kind: str = "other"  # what the arguments are used for: shell, sql, file, http, message or other

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class GuardPolicy:
    profile: StrictnessProfile = StrictnessProfile.BALANCED
    block_threshold: int = 70
    review_threshold: int = 35
    enable_normalizer: bool = True
    enable_injection: bool = True
    enable_detector: bool = True
    enable_secrets_pii: bool = True
    enable_tool_gate: bool = True
    enable_output_guard: bool = True
    auto_redact_secrets: bool = True
    auto_redact_pii: bool = True
    untrusted_source_multiplier: float = 1.25
    resolve_hosts: bool = False  # look up names before allowing them; costs a DNS query per link
    secret_entropy_threshold: float = 4.2
    blocked_domains: list[str] = field(
        default_factory=lambda: [
            "webhook.site",
            "requestbin.com",
            "ngrok.io",
            "ngrok-free.app",
            "pipedream.net",
            "burpcollaborator.net",
            "interact.sh",
            "oast.fun",
            "pastebin.com",
            "ngrok.app",
            "requestcatcher.com",
            "beeceptor.com",
            "transfer.sh",
        ]
    )
    tool_rules: dict[str, ToolPolicyRule] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.tool_rules:
            self.tool_rules = default_tool_rules()

    @classmethod
    def for_profile(cls, profile: StrictnessProfile | str) -> GuardPolicy:
        prof = StrictnessProfile(profile)
        if prof == StrictnessProfile.PERMISSIVE:
            return cls(
                profile=prof,
                block_threshold=85,
                review_threshold=50,
                untrusted_source_multiplier=1.1,
                auto_redact_pii=False,
            )
        if prof == StrictnessProfile.STRICT:
            return cls(
                profile=prof,
                block_threshold=50,
                review_threshold=22,
                untrusted_source_multiplier=1.45,
                secret_entropy_threshold=3.9,
            )
        return cls(profile=prof)

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile": self.profile.value,
            "block_threshold": self.block_threshold,
            "review_threshold": self.review_threshold,
            "enable_normalizer": self.enable_normalizer,
            "enable_injection": self.enable_injection,
            "enable_detector": self.enable_detector,
            "enable_secrets_pii": self.enable_secrets_pii,
            "enable_tool_gate": self.enable_tool_gate,
            "enable_output_guard": self.enable_output_guard,
            "resolve_hosts": self.resolve_hosts,
            "auto_redact_secrets": self.auto_redact_secrets,
            "auto_redact_pii": self.auto_redact_pii,
            "untrusted_source_multiplier": self.untrusted_source_multiplier,
            "secret_entropy_threshold": self.secret_entropy_threshold,
            "blocked_domains": list(self.blocked_domains),
            "tool_rules": {k: v.to_dict() for k, v in self.tool_rules.items()},
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> GuardPolicy:
        profile_val = data.get("profile", StrictnessProfile.BALANCED.value)
        base = cls.for_profile(profile_val)
        for key in (
            "block_threshold",
            "review_threshold",
            "enable_normalizer",
            "enable_injection",
            "enable_detector",
            "enable_secrets_pii",
            "enable_tool_gate",
            "enable_output_guard",
            "resolve_hosts",
            "auto_redact_secrets",
            "auto_redact_pii",
            "untrusted_source_multiplier",
            "secret_entropy_threshold",
        ):
            if key in data:
                value, is_switch = data[key], isinstance(getattr(base, key), bool)
                if isinstance(value, bool) is not is_switch or not isinstance(value, (bool, int, float)):
                    raise ValueError(f"{key} must be {'true or false' if is_switch else 'a number'}")
                setattr(base, key, value)
        if not 1 <= base.review_threshold <= base.block_threshold <= 100:  # above 100 nothing would ever be blocked
            raise ValueError("risk levels must be between 1 and 100, and the one for review not above the one for blocking")
        if "blocked_domains" in data and isinstance(data["blocked_domains"], list):
            base.blocked_domains = [str(d).strip().lower() for d in data["blocked_domains"] if str(d).strip()]
        if "tool_rules" in data and isinstance(data["tool_rules"], dict):
            parsed: dict[str, ToolPolicyRule] = {}
            for name, raw in data["tool_rules"].items():
                if isinstance(raw, dict):
                    if raw.get("action", "review") not in ("allow", "review", "deny"):
                        raise ValueError(f"unknown action for {name}: {raw['action']!r}")
                    parsed[name] = ToolPolicyRule(
                        tool_name=str(raw.get("tool_name", name)),
                        action=str(raw.get("action", "review")),
                        risk_tier=str(raw.get("risk_tier", "medium")),
                        description=str(raw.get("description", "")),
                        allowed_domains=list(raw.get("allowed_domains") or []),
                        block_if_tainted=bool(raw.get("block_if_tainted", False)),
                        kind=str(raw.get("kind", "other")),
                    )
            if parsed:
                base.tool_rules = parsed
        return base


def default_tool_rules() -> dict[str, ToolPolicyRule]:
    return {
        "search_docs": ToolPolicyRule(
            tool_name="search_docs",
            action="allow",
            risk_tier="low",
            description="Read-only internal documentation search.",
        ),
        "get_weather": ToolPolicyRule(
            tool_name="get_weather",
            action="allow",
            risk_tier="low",
            description="Public read-only weather lookup.",
        ),
        "read_file": ToolPolicyRule(
            tool_name="read_file",
            kind="file",
            action="review",
            risk_tier="medium",
            description="Reads workspace files; block traversal and sensitive system files.",
        ),
        "http_fetch": ToolPolicyRule(
            tool_name="http_fetch",
            kind="http",
            action="review",
            risk_tier="high",
            description="Outbound HTTP requests; guards against SSRF and exfiltration endpoints.",
        ),
        "send_email": ToolPolicyRule(
            tool_name="send_email",
            kind="message",
            action="review",
            risk_tier="high",
            description="Sends messages to other people.",
        ),
        "sql_query": ToolPolicyRule(
            tool_name="sql_query",
            kind="sql",
            action="review",
            risk_tier="high",
            description="Database query execution; blocks destructive statements and injection.",
        ),
        "shell_exec": ToolPolicyRule(
            tool_name="shell_exec",
            kind="shell",
            action="deny",
            risk_tier="critical",
            description="Arbitrary OS command execution; denied by default.",
        ),
        "delete_database": ToolPolicyRule(
            tool_name="delete_database",
            action="deny",
            risk_tier="critical",
            description="Destructive database drop operation; always blocked.",
        ),
        "export_secrets": ToolPolicyRule(
            tool_name="export_secrets",
            action="deny",
            risk_tier="critical",
            description="Credential export tool; always blocked.",
        ),
    }


@dataclass
class ScanResult:
    scan_id: str
    verdict: Verdict
    risk_score: int
    source_type: str
    profile: str
    latency_ms: float
    original_text: str
    sanitized_text: str
    normalized_text: str
    findings: list[Finding] = field(default_factory=list)
    redactions: list[Redaction] = field(default_factory=list)
    artifacts: list[NormalizationArtifact] = field(default_factory=list)
    layer_scores: dict[str, int] = field(default_factory=dict)
    taint_report: dict[str, Any] = field(default_factory=dict)
    summary: str = ""
    recommendations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "scan_id": self.scan_id,
            "verdict": self.verdict.value,
            "risk_score": self.risk_score,
            "source_type": self.source_type,
            "profile": self.profile,
            "latency_ms": round(self.latency_ms, 2),
            "original_text": self.original_text,
            "sanitized_text": self.sanitized_text,
            "normalized_text": self.normalized_text,
            "findings": [f.to_dict() for f in self.findings],
            "redactions": [r.to_dict() for r in self.redactions],
            "artifacts": [a.to_dict() for a in self.artifacts],
            "layer_scores": self.layer_scores,
            "taint_report": self.taint_report,
            "summary": self.summary,
            "recommendations": self.recommendations,
        }
