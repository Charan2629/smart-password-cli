from __future__ import annotations

import pytest
from smart_password.generator import generate_password, generate_passphrase


def test_generate_password_default():
    pwd = generate_password(length=16)
    assert len(pwd) == 16
    # Ensure default includes mixed types
    assert any(c.isupper() for c in pwd)
    assert any(c.islower() for c in pwd)
    assert any(c.isdigit() for c in pwd)


def test_generate_password_constraints():
    # Only lowercase and digits
    pwd = generate_password(length=12, use_uppercase=False, use_symbols=False)
    assert len(pwd) == 12
    assert not any(c.isupper() for c in pwd)
    assert not any(c in "!@#$%^&*()_+-=[]{}|;:,.<>?" for c in pwd)


def test_generate_password_exclusions():
    # Exclude all digits and specific letters
    pwd = generate_password(length=10, use_digits=False, exclude_chars="abc")
    assert "a" not in pwd
    assert "b" not in pwd
    assert "c" not in pwd
    assert not any(c.isdigit() for c in pwd)


def test_generate_password_errors():
    with pytest.raises(ValueError):
        generate_password(length=3)  # too short

    with pytest.raises(ValueError):
        generate_password(use_uppercase=False, use_lowercase=False, use_digits=False, use_symbols=False)

    with pytest.raises(ValueError):
        generate_password(exclude_chars="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()_+-=[]{}|;:,.<>?")


def test_generate_passphrase_happy_path():
    phrase = generate_passphrase(num_words=4, separator="-", capitalize=True)
    words = phrase.split("-")
    assert len(words) == 4
    for w in words:
        assert w[0].isupper()


def test_generate_passphrase_with_number():
    phrase = generate_passphrase(num_words=3, separator="_", include_number=True)
    words = phrase.split("_")
    assert len(words) == 3
    # Check that at least one word has a digit at the end or within
    has_digit = any(any(c.isdigit() for c in w) for w in words)
    assert has_digit


def test_generate_passphrase_errors():
    with pytest.raises(ValueError):
        generate_passphrase(num_words=1)

    with pytest.raises(ValueError):
        generate_passphrase(wordlist=[])
