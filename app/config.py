from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field

# Each class describes one section of policy.yaml and what values are allowed.
# If the file has a typo or a bad value, the server refuses to start.
# That's "failing closed": a broken security config should stop everything,
# not silently run with protections off.


class InjectionPolicy(BaseModel):
    enabled: bool = True
    model_threshold: float = Field(0.90, ge=0.0, le=1.0)  # ge/le = must be between 0 and 1


class DataPolicy(BaseModel):
    enabled: bool = True
    # Literal = ONLY these exact words are allowed. "redcat" -> error.
    action: Literal["redact", "block"] = "redact"


class PiiPolicy(DataPolicy):  # inherits enabled + action from DataPolicy
    score_threshold: float = Field(0.4, ge=0.0, le=1.0)
    entities: list[str] = ["EMAIL_ADDRESS", "PHONE_NUMBER", "US_SSN", "CREDIT_CARD"]


class OutputPolicy(BaseModel):
    canary_check: bool = True
    redact: bool = True

class RateLimitPolicy(BaseModel):
    enabled: bool = True
    requests_per_minute: int = Field(20, gt=0)

class LoggingPolicy(BaseModel):
    enabled: bool = True
    file: str = "logs/security.jsonl"

class Policy(BaseModel):
    injection: InjectionPolicy = InjectionPolicy()
    secrets: DataPolicy = DataPolicy()
    pii: PiiPolicy = PiiPolicy()
    output: OutputPolicy = OutputPolicy()
    max_prompt_chars: int = Field(4000, gt=0)
    rate_limit: RateLimitPolicy = RateLimitPolicy()
    logging: LoggingPolicy = LoggingPolicy()


# policy.yaml lives one folder up from this file (the project root)
POLICY_PATH = Path(__file__).resolve().parent.parent / "policy.yaml"


def load_policy(path: Path = POLICY_PATH) -> Policy:
    with open(path) as f:
        # safe_load, NEVER yaml.load: plain yaml.load can be tricked into
        # running code hidden in the file (an "insecure deserialization" bug).
        data = yaml.safe_load(f) or {}
    return Policy(**data)


# Loaded once when the app starts; every module imports this.
POLICY = load_policy()