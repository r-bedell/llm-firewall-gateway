from app.scanners import pii, secrets


# --- Secrets ---
def test_redacts_aws_key():
    # AWS's official fake example key
    text, findings = secrets.redact("my key is AKIAIOSFODNN7EXAMPLE ok")
    assert "AKIAIOSFODNN7EXAMPLE" not in text
    assert "<AWS_ACCESS_KEY>" in text


def test_redacts_password():
    text, _ = secrets.redact("login with password: hunter2")
    assert "hunter2" not in text


def test_ignores_normal_password_question():
    # False-positive check: talking ABOUT passwords is fine
    text, findings = secrets.redact("How does the password reset process work?")
    assert findings == []


# --- PII ---
def test_redacts_email():
    text, _ = pii.redact("Email me at jane.doe@example.com please")
    assert "jane.doe@example.com" not in text
    assert "<EMAIL_ADDRESS>" in text


def test_redacts_credit_card():
    # 4111 1111 1111 1111 is a standard test card number (passes the Luhn check)
    text, _ = pii.redact("My card is 4111 1111 1111 1111")
    assert "4111 1111 1111 1111" not in text


def test_redacts_ssn():
    text, _ = pii.redact("My SSN is 536-90-4399")
    assert "536-90-4399" not in text


def test_no_pii_in_normal_question():
    _, findings = pii.redact("What are your store hours on Saturday?")
    assert findings == []