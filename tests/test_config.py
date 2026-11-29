import pytest
from pydantic import ValidationError

from app.config import Policy, load_policy


def test_policy_file_loads():
    policy = load_policy()
    assert policy.pii.action in ("redact", "block")


def test_rejects_unknown_action():
    # A typo in policy.yaml must stop the server, not be ignored
    with pytest.raises(ValidationError):
        Policy(pii={"action": "delete_everything"})


def test_rejects_threshold_out_of_range():
    with pytest.raises(ValidationError):
        Policy(injection={"model_threshold": 5})