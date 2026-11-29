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