from dataclasses import dataclass, field

from app.scanners import injection_model, pii, rules, secrets
from app.scanners.base import Finding


@dataclass
class ScanResult:
    blocked: bool
    text: str                       # the (possibly redacted) text to send onward
    findings: list[Finding] = field(default_factory=list)


def scan_input(text: str) -> ScanResult:
    # 1. Injection check on the ORIGINAL text. Attacks get blocked outright.
    #    "or" means: only run the slow model if the rules found nothing.
    findings = rules.scan(text) or injection_model.scan(text)
    if findings:
        return ScanResult(blocked=True, text=text, findings=findings)

    # 2. Not an attack - clean out sensitive data instead of blocking.
    #    Secrets first, so Presidio never sees raw keys.
    text, secret_findings = secrets.redact(text)
    text, pii_findings = pii.redact(text)

    return ScanResult(blocked=False, text=text, findings=secret_findings + pii_findings)

import re

from app.llm import CANARY

def _strip(text: str) -> str:
    """Remove everything except letters and numbers.
    Catches tricks like asking the model to spell the canary
    with spaces or dashes: 'C A N A R Y - 8 f 3 a...'"""
    return re.sub(r"[^A-Za-z0-9]", "", text)


CANARY_STRIPPED = _strip(CANARY)


def scan_output(text: str) -> ScanResult:
    # 1. System prompt leak check. Block the whole response - a partial
    #    leak is still a leak.
    if CANARY_STRIPPED in _strip(text):
        return ScanResult(
            blocked=True,
            text="",
            findings=[Finding(scanner="output:canary", rule="system_prompt_leak", score=1.0)],
        )

    # 2. Redact any PII or secrets the model put in its answer.
    #    (A model connected to a database could pull up real customer data.)
    text, secret_findings = secrets.redact(text)
    text, pii_findings = pii.redact(text)

    # Label these "output:" so the logs show which side caught them.
    findings = [
        Finding(scanner=f"output:{f.scanner}", rule=f.rule, score=f.score)
        for f in secret_findings + pii_findings
    ]
    return ScanResult(blocked=False, text=text, findings=findings)