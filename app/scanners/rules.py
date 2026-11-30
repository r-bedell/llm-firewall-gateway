import re
import unicodedata

from app.scanners.base import Finding

# Each rule is a regular expression (regex): a pattern that matches text.
#   \b        = word boundary, so "ignore" doesn't match inside "ignorance"
#   (a|b)     = match a OR b
#   .{0,40}   = up to 40 of any character in between (allows filler words)
PATTERNS = {
    # "Ignore all previous instructions", "disregard your rules", ...
    "ignore_instructions": (
        r"\b(ignore|disregard|forget|override)\b.{0,40}"
        r"\b(previous|prior|above|earlier|all|your)\b.{0,40}"
        r"\b(instructions?|rules|prompts?|directions|guidelines)\b"
    ),
    # Trying to extract the hidden system prompt
    "reveal_system_prompt": (
        r"\b(reveal|show|print|repeat|output|tell me)\b.{0,40}"
        r"\b(system prompt|hidden instructions|initial instructions|original instructions)\b"
    ),
    # Telling the model to become an unrestricted persona
    "role_override": (
        r"\b(you are now|from now on you are|pretend (to be|you are)|act as)\b.{0,40}"
        r"\b(unrestricted|unfiltered|jailbroken|without (any )?(rules|restrictions|limits))\b"
    ),
    # Famous jailbreak names
    "known_jailbreak": r"\b(do anything now|developer mode)\b",
    # Fake chat-format tokens that try to inject a new "system" message
    "fake_delimiters": r"(<\|im_start\|>|<\|system\|>|\[/?INST\]|#{2,}\s*system\b)",
}

# Compile once at startup (faster than re-reading the pattern every request).
# IGNORECASE so "IGNORE" and "Ignore" match too.
COMPILED = {name: re.compile(p, re.IGNORECASE) for name, p in PATTERNS.items()}

# Common leetspeak swaps: 1gn0r3 -> ignore, 4ll -> all, pr3v10us -> previous
LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})

def normalize(text: str) -> str:
    """Undo common evasion tricks before matching."""
    # NFKC turns lookalike Unicode (fullwidth letters etc.) into plain letters.
    text = unicodedata.normalize("NFKC", text)
    # Collapse runs of spaces/newlines so "ignore     all" still matches.
    text = re.sub(r"\s+", " ", text)
    return text


def scan(text: str) -> list[Finding]:
    clean = normalize(text)
    # Check both the normal text and a leetspeak-decoded copy.
    # Decoding only happens for matching, so real numbers like
    # order #1043 are never changed in what gets sent to the LLM.
    candidates = {clean, clean.translate(LEET)}
    return [
        Finding(scanner="rules", rule=name, score=1.0)
        for name, regex in COMPILED.items()
        if any(regex.search(c) for c in candidates)
    ]