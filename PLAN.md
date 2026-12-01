# Implementation Plan: smart-password-cli

## 1. Overview
`smart-password-cli` is a secure, robust Python command-line application for generating customizable passwords and evaluating password strength. It features entropy calculation, character set control, memorable passphrase generation, and a secure CLI interface with argparse.

## 2. Architecture & Module Contracts

- `src/smart_password/generator.py`:
  - `generate_password(length: int = 16, use_uppercase: bool = True, use_lowercase: bool = True, use_digits: bool = True, use_symbols: bool = True, exclude_chars: str = "") -> str`: Generates a cryptographically secure random password using `secrets`. Validates constraints and handles edge cases (e.g., minimum length, all sets disabled).
  - `generate_passphrase(num_words: int = 4, separator: str = "-", capitalize: bool = True, include_number: bool = False) -> str`: Generates a human-memorable passphrase from a built-in curated wordlist.

- `src/smart_password/checker.py`:
  - `evaluate_strength(password: str) -> dict`: Evaluates password strength returning a dictionary containing:
    - `score` (int 0-4 following zxcvbn-style heuristic or entropy-based scoring)
    - `entropy_bits` (float)
    - `crack_time_estimate` (str qualitative estimate)
    - `feedback` (list of str suggestions)
    - `is_common` (bool checking against a top common passwords list)

- `src/smart_password/cli.py`:
  - `main(argv=None) -> int`: Argparse CLI entrypoint supporting subcommands `generate`, `passphrase`, and `check`.

## 3. Target File Tree
- `pyproject.toml`
- `README.md`
- `src/smart_password/__init__.py`
- `src/smart_password/generator.py`
- `src/smart_password/checker.py`
- `src/smart_password/cli.py`
- `tests/__init__.py`
- `tests/test_generator.py`
- `tests/test_checker.py`
- `tests/test_cli.py`

## 4. Acceptance Criteria (Testable via pytest)
1. **Generator Happy Path & Constraints**: `generate_password(length=16)` produces a string of length 16 containing characters from enabled sets. Excluding characters successfully filters them out.
2. **Generator Error Handling**: Requesting length < 4 or disabling all character sets raises a `ValueError`.
3. **Passphrase Generation**: `generate_passphrase(num_words=4)` produces hyphen-separated words with capitalization and valid structure.
4. **Strength Checker Entropy & Scoring**: `evaluate_strength("P@ssw0rd123!")` calculates correct entropy bits, gives high score, and warns if password is too short or common.
5. **Common Password Detection**: `evaluate_strength("password123")` detects common patterns and flags `is_common=True` with low score and constructive feedback.
6. **CLI Execution**: Running `cli.main(["generate", "--length", "12"])` prints a valid 12-char password and exits 0. Running `cli.main(["check", "abc"])` prints strength analysis and suggestions.
