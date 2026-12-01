from __future__ import annotations

import pytest
from smart_password.cli import main


def test_cli_generate(capsys):
    ret = main(["generate", "--length", "12"])
    assert ret == 0
    captured = capsys.readouterr()
    pwd = captured.out.strip()
    assert len(pwd) == 12


def test_cli_passphrase(capsys):
    ret = main(["passphrase", "--words", "3", "--separator", "_"])
    assert ret == 0
    captured = capsys.readouterr()
    phrase = captured.out.strip()
    assert len(phrase.split("_")) == 3


def test_cli_check(capsys):
    ret = main(["check", "P@ssw0rd123!"])
    assert ret == 0
    captured = capsys.readouterr()
    output = captured.out
    assert "Score" in output
    assert "Entropy" in output
    assert "Feedback" in output


def test_cli_generate_invalid(capsys):
    ret = main(["generate", "--length", "2"])
    assert ret == 1
    captured = capsys.readouterr()
    assert "Error" in captured.err
