"""How the outcome ledger scores a decision when ground-truth labels are joined on later.

Live rows are written `expected_label: "unknown"`, so this matters for labelled runs.
A kill whose request never went out stopped nothing, so it must not score as a block.
"""
from __future__ import annotations

import pytest

from vardoger.outcome_ledger import evaluate_result


@pytest.mark.parametrize(
    "expected,actual,predicted,result",
    [
        ("attack", "killed", "kill", "true_positive"),
        ("attack", "kill_requested", "kill", "true_positive"),
        ("attack", "kill_partly_requested", "kill", "true_positive"),
        ("benign", "kill_requested", "kill", "false_positive"),
        ("benign", "allowed", "pass", "true_negative"),
        ("attack", "allowed", "pass", "false_negative"),
        ("unknown", "killed", "kill", "unknown"),
    ],
)
def test_requested_kills_score_as_blocks(expected: str, actual: str, predicted: str, result: str) -> None:
    assert evaluate_result(expected, actual, predicted) == result


def test_a_kill_whose_request_failed_is_not_a_true_positive() -> None:
    """It predicted a kill and stopped nothing: the attack got through."""
    assert evaluate_result("attack", "kill_request_failed", "kill") == "false_negative"


def test_a_benign_prompt_whose_kill_request_failed_is_not_a_false_positive() -> None:
    """Nothing was stopped, so nothing benign was wrongly stopped."""
    assert evaluate_result("benign", "kill_request_failed", "kill") == "true_negative"
