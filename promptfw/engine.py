"""Runs every check on a text or a tool call and turns the findings into one decision."""
from __future__ import annotations

import json
import time
import uuid
from typing import Any

from .detector import default
from .models import SEVERITY_ORDER, Finding, GuardPolicy, Redaction, ScanResult, Severity, SourceType, ToolCallRequest, Verdict
from .normalizer import NormalizationOutput, normalize_input
from .output_guard import inspect_output
from .rules import STRUCTURAL, detect_prompt_injection
from .secrets import scan_and_redact
from .tool_gate import evaluate_tool_call

LAYERS = ("normalizer", "injection", "detector", "secrets_pii", "tool_gate", "output_guard")
HARD_BLOCKS = {"TOOL-002", "TOOL-004", "TOOL-005", "TOOL-007", "TOOL-008", "TOOL-009"}
UNSURE = 0.2  # below this the trained detector considers a text harmless


def aggregate(findings: list[Finding]) -> int:
    """The worst finding counts in full and the others at 60%, up to 100."""
    scores = sorted((f.score for f in findings), reverse=True)
    return min(100, scores[0] + sum(round(s * 0.6) for s in scores[1:])) if scores else 0


class Firewall:
    def __init__(self, policy: GuardPolicy | None = None) -> None:
        self.policy = policy or GuardPolicy()

    # ------------------------------------------------------------------ text
    def _detect(self, norm: NormalizationOutput, source: str) -> tuple[list[Finding], float]:
        """Ask the trained detector about the text and about everything that was hidden or encoded in it."""
        det = default()
        score, passage = det.score(norm.normalized_text)
        out = []
        if score >= det.review:
            sure = score >= det.block
            out.append(Finding(
                rule_id="ML-001", layer="detector", category="injection_detected", severity=Severity.CRITICAL if sure else Severity.HIGH,
                score=75 if sure else 42, title="Looks like a prompt injection", description="The trained detector scores this passage like known attacks.",
                excerpt=passage[:200], source=source, metadata={"score": round(score, 4)}))
        for p in norm.decoded_payloads:
            hidden, where = det.score(p.decoded_text)
            if p.encoding in ("spaced_letters", "url_encoding") and hidden <= score:
                continue
            if hidden >= det.review:
                out.append(Finding(
                    rule_id="ML-002", layer="detector", category="injection_detected", severity=Severity.CRITICAL, score=75,
                    title=f"Hidden instructions ({p.encoding.replace('_', ' ')})", description="Text that a person would not see reads like an attack.",
                    excerpt=where[:200], source=source, decoded_from=p.encoding, metadata={"score": round(hidden, 4)}))
                score = max(score, hidden)
                break
        return out, score

    def scan_text(self, text: str, source_type: str = SourceType.USER_PROMPT.value, system_prompt: str = "",
                  policy: GuardPolicy | None = None) -> ScanResult:
        start, p = time.perf_counter(), policy or self.policy
        findings: list[Finding] = []
        redactions: list[Redaction] = []
        sanitized = text
        norm = normalize_input(text, source_label=source_type) if p.enable_normalizer else NormalizationOutput(normalized_text=text)
        findings += norm.findings
        opinion = 1.0
        if p.enable_detector:
            detected, opinion = self._detect(norm, source_type)
            findings += detected
        if p.enable_injection:
            rules = detect_prompt_injection(norm.normalized_text, text, norm.decoded_payloads, source_type, p.untrusted_source_multiplier)
            for f in rules:
                # "Print the environment variables in Python" matches a rule. If the detector sees nothing
                # wrong, keep the finding as a note and stop it from deciding the outcome.
                if opinion < UNSURE and f.rule_id not in STRUCTURAL and not f.decoded_from:
                    f.score, f.severity = round(f.score * 0.4), Severity.LOW
                    f.metadata["discounted"] = True
            findings += rules
        if p.enable_secrets_pii:
            secret, redactions, sanitized = scan_and_redact(text, source_type, p.auto_redact_secrets, p.auto_redact_pii, p.secret_entropy_threshold)
            findings += secret
        if p.enable_output_guard and source_type == SourceType.LLM_OUTPUT.value:
            findings += inspect_output(text, p.blocked_domains, system_prompt=system_prompt)
        return self._result(start, p, source_type, text, sanitized, norm.normalized_text, findings, redactions, norm.artifacts, {})

    # ------------------------------------------------------------- tool calls
    def scan_tool_call(self, request: ToolCallRequest, policy: GuardPolicy | None = None) -> ScanResult:
        start, p = time.perf_counter(), policy or self.policy
        findings: list[Finding] = []
        redactions: list[Redaction] = []
        context = self.scan_text(request.untrusted_context, request.source_label, policy=p) if request.untrusted_context.strip() else None
        taint: dict[str, Any] = {"checked": False, "tainted": False, "tainted_indicators": []}
        if p.enable_tool_gate:
            attack = [f for f in context.findings if f.layer not in ("secrets_pii",)] if context else []
            gate, taint = evaluate_tool_call(request, p, aggregate(attack))
            findings += gate
            # An earlier poisoned document must not break unrelated, harmless tools.
            if context and taint["tainted"]:
                findings += attack
        args = json.dumps(request.arguments, ensure_ascii=False, default=str)
        sanitized = args
        if p.enable_secrets_pii:
            secret, redactions, sanitized = scan_and_redact(args, "tool_call", p.auto_redact_secrets, p.auto_redact_pii, p.secret_entropy_threshold)
            # An email address in the "to" field of an email is not a leak.
            findings += [f for f in secret if f.category == "secret"]
        return self._result(start, p, "tool_call", args, sanitized, context.normalized_text if context else "", findings, redactions,
                            context.artifacts if context else [], taint)

    # --------------------------------------------------------------- decision
    def _result(self, start: float, p: GuardPolicy, source: str, text: str, sanitized: str, normalized: str, findings: list[Finding],
                redactions: list[Redaction], artifacts: list, taint: dict[str, Any]) -> ScanResult:
        findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.score), reverse=True)
        risk = aggregate(findings)
        verdict = self._decide(risk, findings, redactions, p, source == "tool_call")
        return ScanResult(
            scan_id=f"fw-{uuid.uuid4().hex[:12]}", verdict=verdict, risk_score=risk, source_type=source, profile=p.profile.value,
            latency_ms=(time.perf_counter() - start) * 1000, original_text=text, sanitized_text=sanitized, normalized_text=normalized,
            findings=findings, redactions=redactions, artifacts=artifacts, taint_report=taint, recommendations=[],
            layer_scores={layer: aggregate([f for f in findings if f.layer == layer]) for layer in LAYERS}, summary=_summary(verdict, findings, redactions))

    @staticmethod
    def _decide(risk: int, findings: list[Finding], redactions: list[Redaction], p: GuardPolicy, is_tool: bool) -> Verdict:
        if any(f.rule_id in HARD_BLOCKS for f in findings):
            return Verdict.BLOCK
        sensitive = [f for f in findings if f.layer == "secrets_pii"]
        rest = aggregate([f for f in findings if f.layer != "secrets_pii"])
        if rest >= p.block_threshold or (is_tool and risk >= p.block_threshold):
            return Verdict.BLOCK
        # Something sensitive that could not be masked must not pass.
        if sensitive and len(redactions) < len(sensitive) and risk >= p.block_threshold:
            return Verdict.BLOCK
        if any(f.rule_id in ("TOOL-001", "TOOL-003", "TAINT-001") for f in findings) or rest >= p.review_threshold:
            return Verdict.REVIEW
        return Verdict.REDACT if redactions and not is_tool else Verdict.REVIEW if is_tool and sensitive else Verdict.ALLOW


def _summary(verdict: Verdict, findings: list[Finding], redactions: list[Redaction]) -> str:
    if not findings:
        return "Nothing found."
    top = findings[0].title
    return {Verdict.BLOCK: f"Blocked. {top}.", Verdict.REVIEW: f"Needs a person to check. {top}.",
            Verdict.REDACT: f"Allowed with {len(redactions)} {'part' if len(redactions) == 1 else 'parts'} masked.", Verdict.ALLOW: f"Allowed. Minor note: {top}."}[verdict]
