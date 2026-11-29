from functools import lru_cache

from presidio_analyzer import AnalyzerEngine
from presidio_anonymizer import AnonymizerEngine

from app.config import POLICY
from app.scanners.base import Finding


@lru_cache(maxsize=1)
def get_engines():
    """Load Presidio once (the language model is big)."""
    return AnalyzerEngine(), AnonymizerEngine()


def redact(text: str) -> tuple[str, list[Finding]]:
    analyzer, anonymizer = get_engines()

    # Which PII types and how confident - both come from policy.yaml now
    results = analyzer.analyze(
        text=text,
        entities=POLICY.pii.entities,
        language="en",
        score_threshold=POLICY.pii.score_threshold,
    )
    if not results:
        return text, []

    redacted = anonymizer.anonymize(text=text, analyzer_results=results).text

    # Record the TYPE found, never the value itself
    findings = [
        Finding(scanner="presidio", rule=r.entity_type, score=round(r.score, 2))
        for r in results
    ]
    return redacted, findings