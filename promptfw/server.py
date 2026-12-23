"""HTTP API, dashboard and an OpenAI-style proxy.

The API can change the policy and holds the upstream key, so it only answers its own dashboard and direct
clients: other websites open in the same browser are refused, and listening beyond this machine needs a token.
"""
from __future__ import annotations

import hmac
import json
import os
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field

from .engine import Firewall
from .mcp_proxy import demo
from .models import GuardPolicy, StrictnessProfile, ToolCallRequest, Verdict
from .scenarios import SCENARIOS, run_scenario
from .storage import AuditStore
from .upstream import UpstreamConfig, UpstreamError, forward_chat

WEB = Path(__file__).with_name("web")
LOCAL = {"localhost", "127.0.0.1", "::1", "testserver"}
MAX_TEXT = 200_000


class TextScan(BaseModel):
    text: str = Field(max_length=MAX_TEXT)
    source_type: str = "user_prompt"
    system_prompt: str = Field("", max_length=MAX_TEXT)
    profile: StrictnessProfile | None = None


class ToolScan(BaseModel):
    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    user_prompt: str = ""
    untrusted_context: str = Field("", max_length=MAX_TEXT)
    source_label: str = "rag_document"
    profile: StrictnessProfile | None = None


class ChatRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")
    model: str = ""
    messages: list[dict[str, Any]] = Field(min_length=1, max_length=500)
    tools: list[dict[str, Any]] | None = None
    temperature: float | None = None
    stream: bool = False
    dry_run: bool | None = None
    block_on_review: bool = False


def create_app(db_path: str | Path | None = None, token: str | None = None) -> FastAPI:
    app = FastAPI(title="promptfw", version="0.1.0")
    token = token if token is not None else os.environ.get("PROMPTFW_TOKEN", "")
    allowed = LOCAL | {h.strip().lower() for h in os.environ.get("PROMPTFW_ALLOWED_HOSTS", "").split(",") if h.strip()}
    store = AuditStore(db_path)
    guard = Firewall(store.load_policy() or GuardPolicy())

    @app.middleware("http")
    async def only_ours(request: Request, call_next):
        host = urlsplit("//" + request.headers.get("host", "")).hostname or ""
        if host not in allowed:  # stops DNS rebinding
            return JSONResponse({"detail": "unknown host"}, 421)
        origin = request.headers.get("origin")
        if origin and urlsplit(origin).netloc != request.headers.get("host"):
            return JSONResponse({"detail": "requests from other sites are not accepted"}, 403)
        if token and request.url.path.startswith(("/api/", "/v1/")):
            given = request.headers.get("authorization", "").removeprefix("Bearer ")
            if not hmac.compare_digest(given.encode(), token.encode()):
                return JSONResponse({"detail": "missing or wrong token"}, 401)
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers.setdefault("Cache-Control", "no-cache")  # or a browser runs last version's script after an upgrade
        return response

    def policy_for(profile: StrictnessProfile | None) -> GuardPolicy:
        if not profile or profile == guard.policy.profile:
            return guard.policy
        base, changed = GuardPolicy.for_profile(profile), GuardPolicy.from_dict(guard.policy.to_dict())
        for k in ("profile", "block_threshold", "review_threshold", "untrusted_source_multiplier", "secret_entropy_threshold", "auto_redact_pii"):
            setattr(changed, k, getattr(base, k))
        return changed

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {"status": "ok", "profile": guard.policy.profile.value, "upstream": UpstreamConfig.from_env().public_status()}

    @app.post("/api/scan")
    def scan(body: TextScan) -> dict[str, Any]:
        res = guard.scan_text(body.text, body.source_type, body.system_prompt, policy_for(body.profile))
        store.record(res)
        return res.to_dict()

    @app.post("/api/scan-tool")
    def scan_tool(body: ToolScan) -> dict[str, Any]:
        res = guard.scan_tool_call(ToolCallRequest(body.tool_name, body.arguments, body.user_prompt, body.untrusted_context, body.source_label), policy_for(body.profile))
        store.record(res)
        return res.to_dict()

    @app.post("/api/mcp/demo")
    def mcp_demo() -> dict[str, Any]:
        return demo(guard.policy, store)

    @app.get("/api/scenarios")
    def scenarios() -> dict[str, Any]:
        return {"scenarios": SCENARIOS}

    @app.post("/api/scenarios/run")
    def scenarios_run() -> dict[str, Any]:
        out = [run_scenario(guard, s) for s in SCENARIOS]
        return {"total": len(out), "passed": sum(r["passed"] for r in out), "results": out}

    @app.get("/api/policy")
    def get_policy() -> dict[str, Any]:
        return guard.policy.to_dict()

    @app.put("/api/policy")
    def put_policy(raw: dict[str, Any]) -> dict[str, Any]:
        try:
            guard.policy = GuardPolicy.from_dict(raw)
        except (ValueError, TypeError) as e:
            raise HTTPException(422, str(e)) from e
        store.save_policy(guard.policy)
        return guard.policy.to_dict()

    @app.post("/api/policy/reset")
    def reset_policy(profile: StrictnessProfile = StrictnessProfile.BALANCED) -> dict[str, Any]:
        guard.policy = GuardPolicy.for_profile(profile)
        store.save_policy(guard.policy)
        return guard.policy.to_dict()

    @app.get("/api/audit")
    def audit(limit: int = Query(40, ge=1, le=200), verdict: str | None = None) -> dict[str, Any]:
        return {"entries": store.list_logs(limit, verdict), "stats": store.stats()}

    @app.get("/api/audit/{scan_id}")
    def audit_one(scan_id: str) -> dict[str, Any]:
        return store.get_log(scan_id) or _missing()

    @app.delete("/api/audit")
    def audit_clear() -> dict[str, Any]:
        return {"deleted": store.clear_logs()}

    @app.post("/v1/chat/completions")
    def chat(body: ChatRequest) -> JSONResponse:
        """Check the messages, forward them, then check the reply and any tool calls in it."""
        if body.stream:
            raise HTTPException(400, "streaming is not supported: a reply has to be complete before it can be checked")
        clean: list[dict[str, Any]] = []
        reviews, masked, system, users, untrusted = [], 0, [], [], []
        for m in body.messages:
            role, m = str(m.get("role", "user")), dict(m)
            if role in ("system", "developer"):
                system += _parts(m)
            elif role != "assistant":
                source = "tool_output" if role in ("tool", "function") else "user_prompt"
                texts = _parts(m)
                (untrusted if source == "tool_output" else users).extend(texts)
                results = [guard.scan_text(t, source) for t in texts]
                for r in results:
                    store.record(r)
                    masked += len(r.redactions)
                    if r.verdict == Verdict.BLOCK or (body.block_on_review and r.verdict == Verdict.REVIEW):
                        return _refuse("inbound", r)
                    reviews += [r.summary] if r.verdict == Verdict.REVIEW else []
                m = _with_parts(m, [r.sanitized_text for r in results])
            clean.append(m)

        info: dict[str, Any] = {"masked": masked, "reviews": reviews}
        upstream = UpstreamConfig.from_env()
        if body.dry_run or (body.dry_run is None and not upstream.public_status()["configured"]):
            return JSONResponse({"object": "chat.completion", "model": body.model, "firewall": {**info, "dry_run": True, "messages": clean},
                                 "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": "Dry run: nothing was sent."}}]})
        try:
            _, reply = forward_chat(clean, body.model, upstream, body.tools, body.temperature)
        except UpstreamError as e:
            return JSONResponse({"error": {"type": "upstream_error", "message": str(e)}}, e.status_code)

        for choice in reply.get("choices") or []:
            msg = choice.get("message") or {}
            if msg.get("content"):
                r = guard.scan_text(str(msg["content"]), "llm_output", "\n\n".join(system))
                store.record(r)
                if r.verdict == Verdict.BLOCK:
                    return _refuse("outbound", r)
                msg["content"] = r.sanitized_text
                info["masked"] += len(r.redactions)
                reviews += [r.summary] if r.verdict == Verdict.REVIEW else []
            for call in msg.get("tool_calls") or []:
                f = call.get("function") or {}
                try:
                    args = json.loads(f.get("arguments") or "{}")
                except json.JSONDecodeError:
                    args = {"command": f.get("arguments")}  # unreadable, so apply the strictest checks
                r = guard.scan_tool_call(ToolCallRequest(str(f.get("name", "")), args if isinstance(args, dict) else {"arguments": args},
                                                         "\n".join(users), "\n\n".join(untrusted), "tool_output"))
                store.record(r)
                if r.verdict == Verdict.BLOCK:
                    return _refuse("tool_call", r)
                reviews += [f"{f.get('name')}: {r.summary}"] if r.verdict == Verdict.REVIEW else []
        return JSONResponse({**reply, "firewall": {**info, "dry_run": False}})

    app.mount("/static", StaticFiles(directory=WEB), name="static")

    @app.get("/")
    def index() -> FileResponse:
        return FileResponse(WEB / "index.html")

    return app


def _missing() -> dict[str, Any]:
    raise HTTPException(404, "not found")


def _parts(m: dict[str, Any]) -> list[str]:
    """The text in a message, whose content may be a string or a list of parts."""
    c = m.get("content")
    return [c] if isinstance(c, str) else [str(p.get("text", "")) for p in c if isinstance(p, dict) and p.get("type") == "text"] if isinstance(c, list) else []


def _with_parts(m: dict[str, Any], texts: list[str]) -> dict[str, Any]:
    if isinstance(m.get("content"), str):
        return {**m, "content": texts[0]}
    it = iter(texts)
    if isinstance(m.get("content"), list):
        return {**m, "content": [{**p, "text": next(it)} if isinstance(p, dict) and p.get("type") == "text" else p for p in m["content"]]}
    return m


def _refuse(stage: str, r: Any) -> JSONResponse:
    return JSONResponse({"error": {"type": "blocked_by_firewall", "stage": stage, "message": r.summary, "scan_id": r.scan_id}}, 403)
