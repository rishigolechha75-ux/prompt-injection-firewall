"""Command line. Run `python -m promptfw --help`."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .engine import Firewall
from .mcp_proxy import McpFirewall, demo
from .models import GuardPolicy, ScanResult, SourceType, ToolCallRequest, Verdict
from .scenarios import SCENARIOS, run_scenario
from .storage import AuditStore


def show(r: ScanResult, as_json: bool) -> int:
    if as_json:
        print(json.dumps(r.to_dict(), indent=2, ensure_ascii=False))
    else:
        print(f"{r.verdict.value}  risk {r.risk_score}/100  {r.latency_ms:.1f} ms\n{r.summary}")
        for f in r.findings:
            print(f"  {f.rule_id:9s} {f.title}: {f.excerpt[:100]!r}")
        if r.redactions:
            print(f"Masked text:\n{r.sanitized_text}")
    return 2 if r.verdict == Verdict.BLOCK else 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="promptfw", description="A firewall for prompts, documents, tool calls and replies.")
    p.add_argument("--profile", choices=["permissive", "balanced", "strict"], default="balanced")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="check a text, a file or standard input")
    s.add_argument("text", nargs="?")
    s.add_argument("--file", type=Path)
    s.add_argument("--source", choices=[x.value for x in SourceType], default="user_prompt")
    s.add_argument("--json", action="store_true")
    t = sub.add_parser("tool", help="check a tool call")
    t.add_argument("name")
    t.add_argument("arguments", help="JSON object")
    t.add_argument("--user", default="", help="what the user asked for")
    t.add_argument("--context", default="", help="untrusted text the agent has read")
    t.add_argument("--json", action="store_true")
    sub.add_parser("demo", help="run the built-in scenarios and a poisoned MCP session")
    m = sub.add_parser("mcp", help="wrap an MCP server: promptfw mcp -- python server.py")
    m.add_argument("--user", default="", help="what the user asked for, if known")
    m.add_argument("--block-on-review", action="store_true")
    m.add_argument("command", nargs=argparse.REMAINDER)
    v = sub.add_parser("serve", help="dashboard, API and chat proxy")
    v.add_argument("--host", default="127.0.0.1")
    v.add_argument("--port", type=int, default=8080)
    a = p.parse_args(argv)
    guard = Firewall(GuardPolicy.for_profile(a.profile))

    if a.cmd == "scan":
        text = a.file.read_text(encoding="utf-8") if a.file else a.text if a.text is not None else sys.stdin.read()
        return show(guard.scan_text(text, a.source), a.json)
    if a.cmd == "tool":
        try:
            args = json.loads(a.arguments)
        except json.JSONDecodeError as e:
            p.error(f"arguments are not valid JSON: {e}")
        if not isinstance(args, dict):
            p.error("arguments must be a JSON object")
        return show(guard.scan_tool_call(ToolCallRequest(a.name, args, a.user, a.context)), a.json)
    if a.cmd == "demo":
        results = [run_scenario(guard, s) for s in SCENARIOS]
        for r in results:
            print(f"{'ok  ' if r['passed'] else 'FAIL'} {r['actual_verdict']:7s} {r['title']}")
        print("\nMCP session:")
        for e in demo()["events"]:
            print(f"  {e['step']}. {e['direction']:8s} {e['target']:12s} {e['verdict']:6s} {e['summary']}")
        return 0 if all(r["passed"] for r in results) else 1
    if a.cmd == "mcp":
        fw = McpFirewall(guard, AuditStore(), a.block_on_review)
        fw.user_prompt = a.user
        return fw.run(a.command[1:] if a.command[:1] == ["--"] else a.command)
    if a.host not in ("127.0.0.1", "localhost", "::1") and not os.environ.get("PROMPTFW_TOKEN"):
        p.error("set PROMPTFW_TOKEN before listening on another address: the API can change the policy")
    import uvicorn

    from .server import create_app
    uvicorn.run(create_app(), host=a.host, port=a.port)
    return 0
