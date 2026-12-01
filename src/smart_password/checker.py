from __future__ import annotations

import math
import re

# Top common passwords list for detection
COMMON_PASSWORDS: set[str] = {
    "password", "password123", "123456", "12345678", "123456789", "12345",
    "1234567", "111111", "123123", "abc12345", "qwerty", "admin", "welcome",
    "letmein", "monkey", "dragon", "master", "shadow", "football", "baseball",
    "iloveyou", "trustno1", "p@ssword", "secret", "princess", "matrix", "test"
}

def evaluate_strength(password: str) -> dict:
    """Evaluate the strength of a password, returning score, entropy, crack time, and feedback.

    Args:
        password: Password string to evaluate.

    Returns:
        Dict with keys:
            - score (int 0-4)
            - entropy_bits (float)
            - crack_time_estimate (str)
            - feedback (list[str])
            - is_common (bool)
    """
    if not password:
        return {
            "score": 0,
            "entropy_bits": 0.0,
            "crack_time_estimate": "Instant",
            "feedback": ["Password cannot be empty."],
            "is_common": True
        }

    feedback: list[str] = []
    is_common = password.lower() in COMMON_PASSWORDS

    if is_common:
        feedback.append("This is a very common password and is easily guessed.")

    # Calculate pool size (R) based on character types present
    has_lower = bool(re.search(r"[a-z]", password))
    has_upper = bool(re.search(r"[A-Z]", password))
    has_digit = bool(re.search(r"\d", password))
    has_symbol = bool(re.search(r"[^a-zA-Z0-9]", password))

    pool_size = 0
    if has_lower:
        pool_size += 26
    if has_upper:
        pool_size += 26
    if has_digit:
        pool_size += 10
    if has_symbol:
        pool_size += 32  # standard symbol estimate

    if pool_size == 0:
        pool_size = 1

    length = len(password)
    # Entropy = length * log2(pool_size)
    entropy_bits = length * math.log2(pool_size) if pool_size > 1 else 0.0

    # Length checks & feedback
    if length < 8:
        feedback.append("Password is too short. Use at least 8-12 characters.")
    elif length >= 16:
        feedback.append("Great length! Provides robust protection.")

    if not has_upper:
        feedback.append("Add uppercase letters to increase complexity.")
    if not has_lower:
        feedback.append("Add lowercase letters to increase complexity.")
    if not has_digit:
        feedback.append("Add numbers to increase complexity.")
    if not has_symbol:
        feedback.append("Add special symbols (!@#$...) to increase complexity.")

    # Check for repeating characters or sequential patterns
    if re.search(r"(.)\1{2,}", password):
        feedback.append("Avoid repeating characters consecutively (e.g. 'aaa').")
    if re.search(r"(012|123|234|345|456|567|678|789|abc|bcd|cde|def|qwe|asd|zxc)", password.lower()):
        feedback.append("Avoid common keyboard sequences or sequential numbers.")

    # Scoring heuristic (0 to 4)
    # Base score from entropy
    if entropy_bits < 28:
        score = 0
    elif entropy_bits < 36:
        score = 1
    elif entropy_bits < 60:
        score = 2
    elif entropy_bits < 80:
        score = 3
    else:
        score = 4

    # Penalize common passwords or severe lacks
    if is_common:
        score = min(score, 0)
    if length < 6:
        score = min(score, 0)
    elif length < 8 and score > 1:
        score = 1

    # Crack time estimation (assuming 10 billion guesses/sec)
    guesses_per_sec = 10_000_000_000
    total_combinations = 2 ** entropy_bits
    seconds = total_combinations / guesses_per_sec if guesses_per_sec > 0 else 0

    if seconds < 1:
        crack_time = "Instant"
    elif seconds < 60:
        crack_time = f"{int(seconds)} seconds"
    elif seconds < 3600:
        crack_time = f"{int(seconds / 60)} minutes"
    elif seconds < 86400:
        crack_time = f"{int(seconds / 3600)} hours"
    elif seconds < 31536000:
        crack_time = f"{int(seconds / 86400)} days"
    elif seconds < 31536000 * 100:
        crack_time = f"{int(seconds / 31536000)} years"
    else:
        crack_time = "Centuries+"

    if not feedback and score >= 3:
        feedback.append("Strong password! Well done.")

    return {
        "score": score,
        "entropy_bits": round(entropy_bits, 2),
        "crack_time_estimate": crack_time,
        "feedback": feedback,
        "is_common": is_common
    }
