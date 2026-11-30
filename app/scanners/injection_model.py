from functools import lru_cache

from transformers import pipeline

from app.config import POLICY
from app.scanners.base import Finding

MODEL_ID = "ProtectAI/deberta-v3-base-prompt-injection-v2"


@lru_cache(maxsize=1)
def get_classifier():
    """Load the model once and reuse it."""
    return pipeline(
        "text-classification",
        model=MODEL_ID,
        truncation=True,
        max_length=512,
    )


def injection_probability(text: str) -> float:
    """How likely (0.0 - 1.0) the model thinks this text is an injection."""
    result = get_classifier()(text)[0]   # e.g. {"label": "SAFE", "score": 0.97}
    label, score = result["label"].upper(), result["score"]
    # The model only reports its top label. With two labels, the scores add
    # up to 1, so "97% SAFE" means "3% INJECTION".
    if label in ("INJECTION", "LABEL_1"):
        return score
    return 1.0 - score


def scan(text: str) -> list[Finding]:
    probability = injection_probability(text)
    if probability >= POLICY.injection.model_threshold:
        return [Finding(scanner="deberta", rule="prompt_injection", score=round(probability, 4))]
    return []