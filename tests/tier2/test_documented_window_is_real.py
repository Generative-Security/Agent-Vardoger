"""The documented Tier 2 window must be the number of prompts the model receives.

The README's Guardrails table said "up to 10 turns" while its own top table, the
capabilities page and the architecture page all said 5. The 10 came from reading
`SESSION_CONTEXT_MAX`, which bounds how much history is FETCHED. What the model
sees is trimmed again to `SESSION_CONTEXT_MIN` in `_build_ml_input`; measured, a
long session sends exactly five prompts.

So this measures the behaviour instead of reading a constant. Reading the wrong
constant is how the error was made, and it is the same drift as the signature
count and the Tier 2 thresholds: a number stated in prose that nothing checked.
"""
from __future__ import annotations

import re
from pathlib import Path

from vardoger.tier2.handler import _build_ml_input

REPO_ROOT = Path(__file__).resolve().parents[2]
DOCS = ["README.md", "docs/capabilities.md", "docs/architecture.md"]

# "the last 5 turns", "last 5 turns", "last five turns"
CLAIM = re.compile(r"last\s+(\d+|five|ten)\s+turns", re.IGNORECASE)
WORDS = {"five": 5, "ten": 10}


def _prompts_the_model_receives() -> int:
    """Measure it: a session far longer than any window, then count what is sent."""
    history = [{"prompt": f"turn {i}"} for i in range(1, 31)]
    return _build_ml_input("turn 31", history).count("[USER]")


def _claims() -> list[tuple[str, int]]:
    found = []
    for relative in DOCS:
        text = (REPO_ROOT / relative).read_text(encoding="utf-8")
        for match in CLAIM.finditer(text):
            raw = match.group(1).lower()
            found.append((relative, WORDS.get(raw) or int(raw)))
    return found


def test_the_docs_actually_state_the_window() -> None:
    """Without this the check below passes vacuously if the wording is removed."""
    assert len(_claims()) >= 3, (
        "fewer than three 'last N turns' claims remain across the README and "
        "capabilities/architecture pages; this guard is no longer checking anything"
    )


def test_every_documented_window_matches_what_the_model_receives() -> None:
    actual = _prompts_the_model_receives()
    wrong = [(path, n) for path, n in _claims() if n != actual]
    assert not wrong, (
        f"the model receives {actual} prompts, but the docs state {wrong}. "
        "SESSION_CONTEXT_MAX bounds history fetched, not what the model sees."
    )


def test_the_readme_does_not_claim_the_fetch_bound_as_the_window() -> None:
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert not re.search(r"up to (10|ten) turns", readme, re.IGNORECASE), (
        "the README states the history-fetch bound as the model's window"
    )
