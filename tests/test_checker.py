from __future__ import annotations

import pytest
from smart_password.checker import evaluate_strength


def test_evaluate_strength_strong_password():
    res = evaluate_strength("P@ssw0rd123!_Secure")
    assert res["score"] >= 3
    assert res["entropy_bits"] > 40
    assert res["is_common"] is False
    assert isinstance(res["crack_time_estimate"], str)
    assert isinstance(res["feedback"], list)


def test_evaluate_strength_common_password():
    res = evaluate_strength("password123")
    assert res["is_common"] is True
    assert res["score"] == 0
    assert any("common" in f.lower() for f in res["feedback"])


def test_evaluate_strength_empty_password():
    res = evaluate_strength("")
    assert res["score"] == 0
    assert res["entropy_bits"] == 0.0
    assert res["is_common"] is True
    assert len(res["feedback"]) > 0


def test_evaluate_strength_weak_short_password():
    res = evaluate_strength("abc")
    assert res["score"] == 0
    assert res["entropy_bits"] < 25
    assert any("short" in f.lower() for f in res["feedback"])
