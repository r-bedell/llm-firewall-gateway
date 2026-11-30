from contextlib import asynccontextmanager
from dataclasses import asdict

from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel, Field

from app.firewall import scan_input, scan_output
from app.llm import call_llm
from app.scanners import injection_model, pii
from app.config import POLICY 
from app.rate_limit import limiter
import time
import uuid

from app.security_log import log_event

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Runs once when the server starts: load the model now,
    # so the first user doesn't wait for it.
    injection_model.get_classifier()
    pii.get_engines()
    yield


app = FastAPI(title="LLM Firewall Gateway", version="0.2.0", lifespan=lifespan)


class ChatRequest(BaseModel):
    # max_length stops giant prompts from tying up the server
    # (OWASP calls this "unbounded consumption").
    prompt: str = Field(min_length=1, max_length=POLICY.max_prompt_chars)


class FindingOut(BaseModel):
    scanner: str
    rule: str
    score: float


class ChatResponse(BaseModel):
    response: str
    blocked: bool = False
    redacted: bool = False
    findings: list[FindingOut] = []
    request_id: str = ""

@app.post("/v1/chat", response_model=ChatResponse)
def chat(req: ChatRequest, request: Request):
    start = time.perf_counter()          # high-precision timer for latency
    request_id = str(uuid.uuid4())       # unique ID for this one request
    client_ip = request.client.host if request.client else "unknown"

    def log(action: str, findings: list[FindingOut]) -> None:
        log_event(
            request_id=request_id,
            client_ip=client_ip,
            action=action,
            findings=[f.model_dump() for f in findings],
            prompt_chars=len(req.prompt),
            latency_ms=(time.perf_counter() - start) * 1000,
        )

    def finish(response: ChatResponse, action: str) -> ChatResponse:
        """Every exit path goes through here, so nothing skips the log."""
        log(action, response.findings)
        response.request_id = request_id
        return response

    # 0. RATE LIMIT
    if POLICY.rate_limit.enabled:
        allowed, retry_after = limiter.allow(client_ip)
        if not allowed:
            log("rate_limited", [])
            raise HTTPException(
                status_code=429,
                detail="Too many requests. Slow down.",
                headers={"Retry-After": str(retry_after)},
            )

    # 1. INPUT SCAN
    result = scan_input(req.prompt)
    findings = [FindingOut(**asdict(f)) for f in result.findings]

    if result.blocked:
        return finish(
            ChatResponse(response="Request blocked by security policy.", blocked=True, findings=findings),
            "blocked_input",
        )

    # 2. CALL THE LLM with the redacted prompt
    raw_answer = call_llm(result.text)

    # 3. OUTPUT SCAN
    out = scan_output(raw_answer)
    findings += [FindingOut(**asdict(f)) for f in out.findings]

    if out.blocked:
        return finish(
            ChatResponse(response="Response withheld by security policy.", blocked=True, findings=findings),
            "blocked_output",
        )

    action = "redacted" if findings else "allowed"
    return finish(
        ChatResponse(response=out.text, redacted=bool(findings), findings=findings),
        action,
    )

@app.get("/health")
def health():
    return {"status": "ok"}

