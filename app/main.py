from contextlib import asynccontextmanager
from dataclasses import asdict

from fastapi import FastAPI
from pydantic import BaseModel, Field

from app.firewall import scan_input
from app.llm import call_llm
from app.scanners import injection_model, pii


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
    prompt: str = Field(min_length=1, max_length=4000)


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
def chat(req: ChatRequest):
    result = scan_input(req.prompt)
    findings = [FindingOut(**asdict(f)) for f in result.findings]

    if result.blocked:
        return ChatResponse(
            response="Request blocked by security policy.",
            blocked=True,
            findings=findings,
        )

    # The LLM only ever receives the redacted text
    return ChatResponse(
        response=call_llm(result.text),
        redacted=bool(result.findings),
        findings=findings,
    )

@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/v1/chat", response_model=ChatResponse)
def chat(req: ChatRequest):
    # 1. INPUT SCAN - before the LLM ever sees the prompt
    findings = scan_input(req.prompt)
    if findings:
        return ChatResponse(
            response="Request blocked by security policy.",
            blocked=True,
            findings=[FindingOut(**asdict(f)) for f in findings],
        )

    # 2. Clean - forward to the LLM
    return ChatResponse(response=call_llm(req.prompt))