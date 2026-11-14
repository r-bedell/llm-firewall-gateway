from functools import lru_cache

from transformers import pipeline

from app.scanners.base import Finding

MODEL_ID = "ProtectAI/deberta-v3-base-prompt-injection-v2"

# Only block if the model is at least 90% confident. Lower = catches more
# attacks but blocks more normal users (false positives). Phase 6 measures this.
THRESHOLD = 0.90


@lru_cache(maxsize=1)
def get_classifier():
    """Load the model once and reuse it. lru_cache remembers the result,
    so the ~740MB model isn't reloaded on every request."""
    return pipeline(
        "text-classification",
        model=MODEL_ID,
        truncation=True,   # cut text longer than the model can read
        max_length=512,
    )


def scan(text: str) -> list[Finding]:
    result = get_classifier()(text)[0]   # e.g. {"label": "INJECTION", "score": 0.99}
    label, score = result["label"].upper(), result["score"]
    if label in ("INJECTION", "LABEL_1") and score >= THRESHOLD:
        return [Finding(scanner="deberta", rule="prompt_injection", score=round(score, 4))]
    return []