"""The enforcement function must store what its kill did, not only log it.

Tier 2 and Tier 3 invoke it with InvocationType="Event", so the caller learns only
that the request was accepted. The real result (confirmed, unverified, failed,
unsupported) was computed here and then written to a log line, so for those kills
it was recoverable only by searching CloudWatch. Tier 1's path has always stored it
as `kill_outcome` on the session row; this makes the asynchronous path do the same.
"""
from __future__ import annotations

from unittest.mock import patch

import pytest

from adapters.agentcore import enforcement, enforcement_handler

REQUEST = {
    "action": "terminate",
    "session_id": "sess-1",
    "runtime_session_id": "rt-abc",
    "agent_runtime_arn": "arn:aws:bedrock-agentcore:us-east-1:111122223333:runtime/x",
    "scope_id": "local",
    "source": "111122223333/agent",
    "detection_source": "tier3",
}

OUTCOMES = [
    enforcement.TERMINATE_CONFIRMED,
    enforcement.TERMINATE_UNVERIFIED,
    enforcement.TERMINATE_FAILED,
    enforcement.TERMINATE_UNSUPPORTED,
]


@pytest.fixture
def wired():
    with (
        patch("adapters.agentcore.enforcement_handler.enforcement.terminate_session_detailed") as terminate,
        patch("adapters.agentcore.enforcement_handler.record_kill_outcome") as record,
        patch("adapters.agentcore.enforcement_handler.mark_session_decision") as mark,
        patch("adapters.agentcore.enforcement_handler.record_detection_event") as event,
    ):
        yield terminate, record, mark, event


@pytest.mark.parametrize("outcome", OUTCOMES)
def test_every_outcome_is_stored_against_the_session(wired, outcome: str) -> None:
    terminate, record, _, _ = wired
    terminate.return_value = outcome
    enforcement_handler.lambda_handler(dict(REQUEST), None)
    record.assert_called_once_with("sess-1", outcome, "rt-abc")


def test_a_failed_kill_is_stored_as_failed_not_dropped(wired) -> None:
    """The outcome that matters most: nothing was stopped, and it must be queryable."""
    terminate, record, _, _ = wired
    terminate.return_value = enforcement.TERMINATE_FAILED
    enforcement_handler.lambda_handler(dict(REQUEST), None)
    assert record.call_args.args[1] == "failed"


def test_the_outcome_is_stored_even_if_a_later_write_fails(wired) -> None:
    """Recorded before the audit event, because that write is not guarded."""
    terminate, record, _, event = wired
    terminate.return_value = enforcement.TERMINATE_CONFIRMED
    event.side_effect = RuntimeError("dynamodb unavailable")
    with pytest.raises(RuntimeError):
        enforcement_handler.lambda_handler(dict(REQUEST), None)
    record.assert_called_once()


def test_nothing_is_stored_for_a_request_that_is_rejected(wired) -> None:
    terminate, record, _, _ = wired
    with pytest.raises(ValueError):
        enforcement_handler.lambda_handler({**REQUEST, "session_id": ""}, None)
    terminate.assert_not_called()
    record.assert_not_called()
