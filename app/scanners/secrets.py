import re

from app.scanners.base import Finding

# Each provider formats its keys in a recognizable way.
# Secret scanners like GitHub's and truffleHog work on this same idea.
SECRET_PATTERNS = {
    # AWS access keys always start with AKIA (or ASIA for temporary ones) + 16 chars
    "AWS_ACCESS_KEY": r"\b(AKIA|ASIA)[0-9A-Z]{16}\b",
    # GitHub tokens: ghp_, gho_, ghu_, ghs_, ghr_ prefixes
    "GITHUB_TOKEN": r"\bgh[pousr]_[A-Za-z0-9]{36,}\b",
    # Slack tokens: xoxb-, xoxp-, etc.
    "SLACK_TOKEN": r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b",
    # Common "sk-..." style API keys (OpenAI, Stripe, and others)
    "API_KEY": r"\bsk-[A-Za-z0-9_-]{20,}\b",
    # JWTs (login tokens): three base64 chunks, the first two start with "eyJ"
    "JWT": r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
    # Private key blocks (SSH, TLS) - like the one in your ~/.ssh folder
    "PRIVATE_KEY": r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)",
    # "password: hunter2" or "pwd=abc123". (?i) = ignore case
    "PASSWORD": r"(?i)\b(password|passwd|pwd)\s*[:=]\s*\S+",
}

COMPILED = {name: re.compile(p) for name, p in SECRET_PATTERNS.items()}


def redact(text: str) -> tuple[str, list[Finding]]:
    """Replace every secret with a <TAG>. Returns the cleaned text + what was found."""
    findings = []
    for name, regex in COMPILED.items():
        # subn = substitute + count how many replacements happened
        text, count = regex.subn(f"<{name}>", text)
        if count:
            findings.append(Finding(scanner="secrets", rule=name, score=1.0))
    return text, findings