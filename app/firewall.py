import re
from dataclasses import dataclass, field

from app.config import POLICY
from app.llm import CANARY
from app.scanners import injection_model, pii, rules, secrets
from app.scanners.base import Finding


@dataclass
class ScanResult:
    blocked: bool
    text: str
    findings: list[Finding] = field(default_factory=list)


def scan_input(text: str) -> ScanResult:
    # 1. Injection check - attacks are always blocked
    if POLICY.injection.enabled:
        findings = rules.scan(text) or injection_model.scan(text)
        if findings:
            return ScanResult(blocked=True, text=text, findings=findings)

    all_findings: list[Finding] = []

    # 2. Secrets - redact or block, depending on policy
    if POLICY.secrets.enabled:
        text, found = secrets.redact(text)
        if found and POLICY.secrets.action == "block":
            return ScanResult(blocked=True, text="", findings=found)
        all_findings += found

    # 3. PII - redact or block, depending on policy
    if POLICY.pii.enabled:
        text, found = pii.redact(text)
        if found and POLICY.pii.action == "block":
            return ScanResult(blocked=True, text="", findings=all_findings + found)
        all_findings += found

    return ScanResult(blocked=False, text=text, findings=all_findings)


def _strip(text: str) -> str:
    """Keep only letters and numbers (catches 'C A N A R Y' spacing tricks)."""
    return re.sub(r"[^A-Za-z0-9]", "", text)


CANARY_STRIPPED = _strip(CANARY)


def scan_output(text: str) -> ScanResult:
    # 1. System prompt leak check
    if POLICY.output.canary_check and CANARY_STRIPPED in _strip(text):
        return ScanResult(
            blocked=True,
            text="",
            findings=[Finding(scanner="output:canary", rule="system_prompt_leak", score=1.0)],
        )

    if not POLICY.output.redact:
        return ScanResult(blocked=False, text=text)

    # 2. Redact PII/secrets the model put in its answer
    text, secret_findings = secrets.redact(text)
    text, pii_findings = pii.redact(text)
    findings = [
        Finding(scanner=f"output:{f.scanner}", rule=f.rule, score=f.score)
        for f in secret_findings + pii_findings
    ]
    return ScanResult(blocked=False, text=text, findings=findings)