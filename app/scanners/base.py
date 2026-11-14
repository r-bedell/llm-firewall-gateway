from dataclasses import dataclass


@dataclass
class Finding:
    """One detection. Every scanner returns a list of these (empty = clean)."""
    scanner: str   # which layer caught it, e.g. "rules" or "deberta"
    rule: str      # what it matched, e.g. "ignore_instructions"
    score: float   # confidence from 0.0 to 1.0 (rules are always 1.0)