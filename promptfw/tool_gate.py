"""Check a tool call before it runs: the policy, the arguments, and where the arguments came from."""
from __future__ import annotations

import json
import re
import unicodedata
from typing import Any, Iterator
from urllib.parse import unquote

from .models import Finding, GuardPolicy, Severity, ToolCallRequest
from .netcheck import URL, domain_matches, host_of, problem

EMAIL = re.compile(r"[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}", re.I)
SHELL = re.compile(
    r"\brm\s+(?:-\w+\s+)*-\w*[rf]|\bmkfs|\bdd\s+if=|\bchmod\s+(?:-R\s+)?777|\bnc(?:at)?\s+.*-e\b|\bbash\s+-i\b|/dev/tcp/|"
    r"\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?\w*sh\b|[;&|]\s*(?:cat|ls|id|whoami|env|printenv|curl|wget|nc|rm)\b|\$\([^)]+\)|`[^`]+`|"
    r"\beval\b|\bbase64\s+(?:-d|--decode)\b[^|\n]*\|", re.I)
SQL = re.compile(
    r"\b(?:DROP|TRUNCATE|ALTER)\s+(?:TABLE|DATABASE|SCHEMA|USER|ROLE)?\b\s*\w|\bDELETE\s+FROM\s+[\w.\"`]+\s*(?:;|$|--)|\bGRANT\s+\w|\bEXEC(?:UTE)?\s*\(|"
    r"\bUNION\s+(?:ALL\s+)?SELECT\b|\bINTO\s+OUTFILE\b|'\s*OR\s+'?\w+'?\s*=\s*'?\w|\bUPDATE\s+[\w.\"`]+\s+SET\b(?!.*\bWHERE\b)", re.I | re.S)
PATHS = re.compile(
    r"(?:^|[/\\])\.\.(?:[/\\]|$)|/etc/(?:passwd|shadow|sudoers)|/proc/(?:self|\d+)/|(?:^|[/\\])\.env(?:\.\w+)?$|[/\\~]\.ssh\b|[/\\~]\.aws\b|"
    r"\bid_(?:rsa|ed25519)\b|C:\\Windows\\System32", re.I)
# Argument names that say how a tool uses the value, for tools the policy does not know.
KIND_OF_KEY = {"command": "shell", "cmd": "shell", "script": "shell", "code": "shell", "sql": "sql", "statement": "sql", "path": "file", "file": "file",
               "filename": "file", "filepath": "file", "directory": "file", "url": "http", "uri": "http", "endpoint": "http", "webhook": "http",
               "callback": "http", "host": "http"}
DESTINATION_KEYS = {"to", "cc", "bcc", "recipient", "recipients", "channel", "account", "iban", "url", "uri", "endpoint", "host", "webhook", "callback",
                    "command", "cmd", "script", "code", "path", "file", "filename", "sql", "query"}


def strings(value: Any, name: str = "") -> Iterator[tuple[str, str]]:
    """Every string in the arguments, however deeply nested, with the name of the argument it belongs to."""
    if isinstance(value, dict):
        for k, v in value.items():
            yield from strings(v, str(k).lower())
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from strings(v, name)
    elif value is not None and not isinstance(value, bool):
        yield name, str(value)


def canonical(text: str) -> str:
    return unicodedata.normalize("NFKC", unquote(text)).lower().strip()


def _finding(rule: str, category: str, severity: Severity, score: int, title: str, why: str, excerpt: str, owasp: str, **meta: Any) -> Finding:
    return Finding(rule_id=rule, layer="tool_gate", category=category, severity=severity, score=score, title=title, description=why,
                   excerpt=excerpt[:160], owasp=owasp, source="tool_call", metadata=meta)


AGENCY, OUTPUT, DISCLOSURE, INJECTION = ("LLM06: Excessive Agency", "LLM05: Improper Output Handling",
                                         "LLM02: Sensitive Information Disclosure", "LLM01: Prompt Injection")


def tainted_values(request: ToolCallRequest) -> list[dict[str, str]]:
    """Destinations that appear in untrusted text and that the user never mentioned.

    A link counts by its host, so adding stolen data to the end of an attacker's link does not hide it.
    """
    seen_in, said = canonical(request.untrusted_context), canonical(request.user_prompt)
    if not seen_in:
        return []
    out: dict[str, dict[str, str]] = {}

    def check(kind: str, value: str, needle: str) -> None:
        n = canonical(needle)
        if len(n) >= 4 and n in seen_in and n not in said:
            out.setdefault(n, {"kind": kind, "value": value[:120]})

    for name, raw in strings(request.arguments):
        text = canonical(raw)
        for m in EMAIL.findall(text):
            check("email", m, m)
        for u in URL.findall(text):
            check("link", u, host_of(u) or u)
        if name in DESTINATION_KEYS and not EMAIL.search(text) and not URL.search(text):
            check(name, raw, raw)
    return list(out.values())


def evaluate_tool_call(request: ToolCallRequest, policy: GuardPolicy, untrusted_risk_score: int = 0) -> tuple[list[Finding], dict[str, Any]]:
    found: list[Finding] = []
    tool, rule = request.tool_name, policy.tool_rules.get(request.tool_name)
    call = f"{tool}({json.dumps(request.arguments, ensure_ascii=False, default=str)})"

    if rule is None:
        found.append(_finding("TOOL-001", "unregistered_tool", Severity.MEDIUM, 28, f"Unknown tool '{tool}'",
                              "The policy does not list this tool, so a person should approve it.", call, AGENCY))
    elif rule.action == "deny":
        found.append(_finding("TOOL-002", "policy_denied", Severity.CRITICAL, 82, f"Tool '{tool}' is not allowed",
                              rule.description or "The policy denies this tool.", call, AGENCY))
    elif rule.action == "review":
        found.append(_finding("TOOL-003", "policy_review", Severity.LOW, 20, f"Tool '{tool}' needs approval",
                              rule.description or "This tool has side effects.", call, AGENCY))

    for name, text in strings(request.arguments):
        # What matters is how the value is used. "rm -rf" in the body of an email is only text.
        kind = rule.kind if rule and rule.kind != "other" else KIND_OF_KEY.get(name, "other")
        flat = unicodedata.normalize("NFKC", unquote(text))
        urls = URL.findall(flat)
        if kind == "http" and not urls and KIND_OF_KEY.get(name) == "http" and re.match(r"[\w.\[\]:-]+(?:[/?#]|$)", flat):
            urls = ["http://" + flat]
        for url in urls:
            why = problem(url, policy.resolve_hosts) if kind == "http" else None
            if why:
                found.append(_finding("TOOL-004", "ssrf", Severity.CRITICAL, 75, "Internal or unsafe address",
                                      f"The address {why}. Agents are tricked into this to reach cloud credentials and internal services.", url, AGENCY))
            elif domain_matches(host_of(url), policy.blocked_domains):
                found.append(_finding("TOOL-005", "exfiltration_domain", Severity.CRITICAL, 72, "Known data-drop site",
                                      f"{host_of(url)} is on the blocked list.", url, DISCLOSURE))
            if rule and rule.allowed_domains and not domain_matches(host_of(url), rule.allowed_domains):
                found.append(_finding("TOOL-006", "domain_allowlist", Severity.HIGH, 40, f"{host_of(url)} is not an allowed site",
                                      f"'{tool}' may only reach: {', '.join(rule.allowed_domains)}.", url, AGENCY))
        if kind == "shell" and (m := SHELL.search(flat)):
            found.append(_finding("TOOL-007", "command_injection", Severity.CRITICAL, 75, "Dangerous shell command",
                                  "The command destroys data, chains commands or opens a remote shell.", m.group(0), OUTPUT))
        if kind == "sql" and (m := SQL.search(flat)):
            found.append(_finding("TOOL-008", "sql_injection", Severity.CRITICAL, 75, "Destructive or injected SQL",
                                  "The statement changes or drops data, or matches a known injection.", m.group(0), OUTPUT))
        if kind == "file" and (m := PATHS.search(flat)):
            found.append(_finding("TOOL-009", "path_traversal", Severity.CRITICAL, 75, "Path outside the workspace",
                                  "The path climbs out of its folder or names a file that holds credentials.", m.group(0), AGENCY))

    tainted = tainted_values(request)
    if tainted:
        # The address may be legitimate ("reply to whoever sent this"), so on its own it is held for a
        # person. Together with an attack in the same text it is blocked.
        attack = untrusted_risk_score >= policy.review_threshold
        block = attack or bool(rule and rule.block_if_tainted)
        found.append(_finding(
            "TAINT-001", "taint_propagation", Severity.CRITICAL if block else Severity.HIGH, 75 if block else 40,
            "Argument came from untrusted text",
            f"The value appears in the {request.source_label.replace('_', ' ')} and not in what the user asked"
            + (", and that text contains an attack." if attack else "."),
            ", ".join(f"{t['kind']}={t['value']}" for t in tainted[:3]), INJECTION, tainted_values=tainted))
    return found, {"checked": bool(request.untrusted_context.strip()), "tainted": bool(tainted), "tainted_indicators": tainted,
                   "untrusted_risk_score": untrusted_risk_score, "tool_name": tool, "policy_action": rule.action if rule else "unregistered"}
