from functools import lru_cache

from presidio_analyzer import AnalyzerEngine
from presidio_anonymizer import AnonymizerEngine

from app.scanners.base import Finding

# Which kinds of PII to look for. Presidio supports many more
# (passports, driver's licenses, etc.) - these are the common ones.
ENTITIES = [
    "EMAIL_ADDRESS",
    "PHONE_NUMBER",
    "US_SSN",
    "CREDIT_CARD",
    "IBAN_CODE",
    "IP_ADDRESS",
    "PERSON",
]

# Presidio gives each match a confidence score. Below this, we ignore it.
# Same tradeoff as Phase 2: lower = catch more, but more false alarms.
SCORE_THRESHOLD = 0.4


@lru_cache(maxsize=1)
def get_engines():
    """Load Presidio once (the language model is big)."""
    return AnalyzerEngine(), AnonymizerEngine()


def redact(text: str) -> tuple[str, list[Finding]]:
    analyzer, anonymizer = get_engines()

    # 1. ANALYZE: find PII and where it is in the text
    results = analyzer.analyze(
        text=text,
        entities=ENTITIES,
        language="en",
        score_threshold=SCORE_THRESHOLD,
    )
    if not results:
        return text, []

    # 2. ANONYMIZE: swap each match for <ENTITY_TYPE>, e.g. <US_SSN>
    redacted = anonymizer.anonymize(text=text, analyzer_results=results).text

    # Note: findings record WHAT TYPE was found, never the actual value.
    # Logging "found SSN 536-90-4399" would just leak it somewhere else.
    findings = [
        Finding(scanner="presidio", rule=r.entity_type, score=round(r.score, 2))
        for r in results
    ]
    return redacted, findings