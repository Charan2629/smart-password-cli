# Smart Password CLI (`smart-password-cli`)

A secure, robust Python command-line application for generating customizable passwords, memorable passphrases, and evaluating password strength with entropy calculations and constructive feedback.

## Features

- **Secure Password Generator**: Generates cryptographically secure random passwords using Python's `secrets` module with fine-grained control over character sets (uppercase, lowercase, digits, symbols) and custom exclusion lists.
- **Memorable Passphrase Generator**: Creates human-memorable multi-word passphrases from a curated wordlist with configurable separators, capitalization, and optional numeric modifiers.
- **Strength Analyzer**: Evaluates password strength (scoring 0–4), calculates exact entropy bits, estimates crack time against brute-force attacks, checks against top common passwords, and provides actionable feedback.
- **CLI Interface**: Intuitive command-line interface powered by `argparse`.

---

## Installation

1. Create and activate a virtual environment:
   ```bash
   python -m venv .venv
   # On macOS/Linux:
   source .venv/bin/activate
   # On Windows:
   .venv\Scripts\activate
   ```

2. Install the package in editable mode:
   ```bash
   pip install -e .
   ```

---

## Usage

Once installed, use the `smart-password` command:

### 1. Generate a Password
```bash
# Generate a default 16-character secure password
smart-password generate

# Generate a 12-character password without symbols
smart-password generate --length 12 --no-symbols

# Exclude specific ambiguous characters
smart-password generate -l 16 -x "O0Il1"
```

### 2. Generate a Memorable Passphrase
```bash
# Generate a 4-word hyphen-separated capitalized passphrase
smart-password passphrase --words 4

# Use custom separators and include a random number
smart-password passphrase -w 3 -s "_" --number
```

### 3. Check Password Strength
```bash
smart-password check "P@ssw0rd123!_Secure"
```

---

## Running Tests

Run the test suite using `pytest`:

```bash
pytest
```
