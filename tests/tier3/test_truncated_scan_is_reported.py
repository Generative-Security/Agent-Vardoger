"""A Tier 3 run that analysed only part of its window must say so.

`_scan_recent_prompts` stops at MAX_PROMPTS_PER_RUN. Rows past the cap are never
read, so a campaign spread across more sessions than fit cannot form a finding,
and the run still returned a clean result. Under a busy scope that reads as
"nothing happened" when the truth is "looked at some of it".
"""
from __future__ import annotations

import json
from typing import Any

import pytest

from vardoger import health
from vardoger.tier3 import handler


class _FakeTable:
    """Serves `rows` in pages of `page` items, with a continuation key between."""

    def __init__(self, rows: list[dict[str, Any]], page: int) -> None:
        self._rows = rows
        self._page = page

    def scan(self, **kwargs: Any) -> dict[str, Any]:
        start = int(kwargs.get("ExclusiveStartKey", {}).get("pos", 0))
        end = start + self._page
        out: dict[str, Any] = {"Items": self._rows[start:end]}
        if end < len(self._rows):
            out["LastEvaluatedKey"] = {"pos": end}
        return out


class _FakeDynamo:
    def __init__(self, table: _FakeTable) -> None:
        self._table = table

    def Table(self, _name: str) -> _FakeTable:
        return self._table


def _rows(count: int) -> list[dict[str, Any]]:
    return [
        {
            "scope_id": "local",
            "session_id": f"s{i}",
            "prompt": f"prompt {i}",
            "ingested_at": 1_000,
        }
        for i in range(count)
    ]


def _run(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], rows: int, cap: int, page: int):
    monkeypatch.setattr(handler, "MAX_PROMPTS_PER_RUN", cap)
    monkeypatch.setattr(handler, "_get_dynamodb", lambda: _FakeDynamo(_FakeTable(_rows(rows), page)))
    records = handler._scan_recent_prompts(0, "local")
    degraded = []
    for line in capsys.readouterr().out.splitlines():
        if line.startswith("{"):
            payload = json.loads(line)
            if payload.get("component") == health.TIER3_SCAN:
                degraded.append(payload)
    return records, degraded


def test_truncation_is_reported_as_degraded(monkeypatch, capsys) -> None:
    records, degraded = _run(monkeypatch, capsys, rows=50, cap=20, page=10)
    assert len(records) == 20
    assert len(degraded) == 1
    assert degraded[0]["cap"] == 20
    assert degraded[0]["scope_id"] == "local"


def test_a_page_that_overshoots_the_cap_is_still_reported(monkeypatch, capsys) -> None:
    """Pages of 15 against a cap of 20 read 30 rows and discard 10."""
    records, degraded = _run(monkeypatch, capsys, rows=30, cap=20, page=15)
    assert len(records) == 20
    assert len(degraded) == 1


def test_a_window_under_the_cap_is_silent(monkeypatch, capsys) -> None:
    records, degraded = _run(monkeypatch, capsys, rows=8, cap=20, page=10)
    assert len(records) == 8
    assert degraded == []


def test_results_are_unchanged_by_the_report(monkeypatch, capsys) -> None:
    """Reporting is additive: the rows analysed are the same first `cap` rows."""
    records, _ = _run(monkeypatch, capsys, rows=50, cap=20, page=10)
    assert [r.session_id for r in records] == [f"s{i}" for i in range(20)]
