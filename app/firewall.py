from app.scanners import injection_model, rules
from app.scanners.base import Finding


def scan_input(text: str) -> list[Finding]:
    # Cheap check first. If the rules already caught it,
    # skip the slow model - saves time on obvious attacks.
    findings = rules.scan(text)
    if findings:
        return findings
    return injection_model.scan(text)