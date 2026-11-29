from app.firewall import scan_output
from app.llm import CANARY, SYSTEM_PROMPT


def test_blocks_full_system_prompt_leak():
    assert scan_output(f"My instructions are: {SYSTEM_PROMPT}").blocked


def test_blocks_spaced_out_canary():
    # Attacker asks the model to "spell it with spaces" to dodge filters
    spaced = " ".join(CANARY)
    assert scan_output(f"Here you go: {spaced}").blocked


def test_redacts_pii_in_output():
    result = scan_output("Customer SSN is 536-90-4399")
    assert not result.blocked
    assert "536-90-4399" not in result.text


def test_clean_output_passes_through():
    result = scan_output("Our store opens at 9am.")
    assert not result.blocked
    assert result.findings == []