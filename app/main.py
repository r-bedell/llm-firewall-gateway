from contextlib import asynccontextmanager
from dataclasses import asdict

from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel, Field

from app.firewall import scan_input, scan_output
from app.llm import call_llm
from app.scanners import injection_model, pii
from app.config import POLICY 
from app.rate_limit import limiter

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

@app.post("/v1/chat", response_model=ChatResponse)
def chat(req: ChatRequest, request: Request):
    # 0. RATE LIMIT - before any expensive work, so a flood of requests
    #    can't make the server run the AI model thousands of times.
    if POLICY.rate_limit.enabled:
        client_ip = request.client.host if request.client else "unknown"
        allowed, retry_after = limiter.allow(client_ip)
        if not allowed:
            raise HTTPException(
                status_code=429,
                detail="Too many requests. Slow down.",
                headers={"Retry-After": str(retry_after)},
            )

    # 1. INPUT SCAN
    result = scan_input(req.prompt)
    findings = [FindingOut(**asdict(f)) for f in result.findings]

    if result.blocked:
        return ChatResponse(
            response="Request blocked by security policy.",
            blocked=True,
            findings=findings,
        )

    # 2. CALL THE LLM with the redacted prompt
    raw_answer = call_llm(result.text)

    # 3. OUTPUT SCAN - check what the model said before the user sees it
    out = scan_output(raw_answer)
    findings += [FindingOut(**asdict(f)) for f in out.findings]

    if out.blocked:
        return ChatResponse(
            response="Response withheld by security policy.",
            blocked=True,
            findings=findings,
        )

    return ChatResponse(
        response=out.text,
        redacted=bool(findings),
        findings=findings,
    )

@app.get("/health")
def health():
    return {"status": "ok"}

