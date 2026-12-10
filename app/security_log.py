import json
import logging
from datetime import datetime, timezone
from pathlib import Path
import os

from app.config import POLICY

# An environment variable can override the log location (tests use this).
# Otherwise use the path from policy.yaml.
LOG_PATH = Path(
    os.environ.get(
        "SECURITY_LOG_FILE",
        Path(__file__).resolve().parent.parent / POLICY.logging.file,
    )
)

# How serious each outcome is. SIEMs sort and alert on severity.
SEVERITY = {
    "allowed": "info",
    "redacted": "medium",
    "rate_limited": "medium",
    "blocked_input": "high",
    "blocked_output": "high",
}


class JsonFormatter(logging.Formatter):
    """Write each event as one line of JSON ("JSON Lines" format).
    json.dumps also escapes newlines, so nothing can forge a fake
    extra log line (an attack called log injection)."""

    def format(self, record: logging.LogRecord) -> str:
        return json.dumps(record.msg)


def _build_logger() -> logging.Logger:
    logger = logging.getLogger("llm_firewall.security")
    logger.setLevel(logging.INFO)
    logger.propagate = False  # don't also dump these into uvicorn's normal output
    if not logger.handlers:   # avoid adding duplicate handlers on reload
        LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        handler = logging.FileHandler(LOG_PATH)
        handler.setFormatter(JsonFormatter())
        logger.addHandler(handler)
    return logger


_logger = _build_logger()


def log_event(
    *,
    request_id: str,
    client_ip: str,
    action: str,
    findings: list[dict],
    prompt_chars: int,
    latency_ms: float,
) -> None:
    """Record one gateway decision. Never pass prompt text or matched values in here."""
    if not POLICY.logging.enabled:
        return
    _logger.info({
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event": "llm_gateway_request",
        "severity": SEVERITY.get(action, "info"),
        "action": action,
        "request_id": request_id,
        "client_ip": client_ip,
        "finding_count": len(findings),
        "findings": findings,
        "prompt_chars": prompt_chars,   # the length only, never the text
        "latency_ms": round(latency_ms, 1),
    })