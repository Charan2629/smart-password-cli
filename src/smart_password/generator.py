from __future__ import annotations

import secrets
import string

# Curated wordlist for memorable passphrases (EFF large wordlist subset)
DEFAULT_WORDLIST: list[str] = [
    "apple", "bandit", "cactus", "dragon", "eagle", "falcon", "galaxy", "harbor",
    "iguana", "jungle", "kettle", "lemon", "magnet", "nebula", "orchid", "planet",
    "quartz", "rocket", "summit", "tiger", "umbrella", "vortex", "walnut", "xenon",
    "yellow", "zephyr", "anchor", "bridge", "crystal", "delta", "engine", "forest",
    "glacier", "horizon", "island", "jacket", "kiosk", "lantern", "mosaic", "nomad",
    "oasis", "pioneer", "quasar", "relic", "saffron", "tundra", "uranus", "velvet",
    "whisper", "yacht", "zenith", "breeze", "cobalt", "dynasty", "eclipse", "frost",
    "granite", "haven", "ignite", "jigsaw", "kinetic", "lagoon", "mirage", "nectar",
    "onyx", "prism", "quantum", "ripple", "solstice", "talisman", "utopia", "vortex"
]

def generate_password(
    length: int = 16,
    use_uppercase: bool = True,
    use_lowercase: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
    exclude_chars: str = ""
) -> str:
    """Generate a cryptographically secure random password.

    Args:
        length: Desired length of password (minimum 4).
        use_uppercase: Include uppercase letters (A-Z).
        use_lowercase: Include lowercase letters (a-z).
        use_digits: Include digits (0-9).
        use_symbols: Include punctuation symbols.
        exclude_chars: Characters to exclude from the pool.

    Returns:
        Generated password string.

    Raises:
        ValueError: If length < 4 or no character sets are enabled / left after exclusion.
    """
    if length < 4:
        raise ValueError("Password length must be at least 4 characters.")

    upper_pool = string.ascii_uppercase
    lower_pool = string.ascii_lowercase
    digit_pool = string.digits
    symbol_pool = "!@#$%^&*()_+-=[]{}|;:,.<>?"

    char_pools: list[str] = []
    if use_uppercase:
        char_pools.append(upper_pool)
    if use_lowercase:
        char_pools.append(lower_pool)
    if use_digits:
        char_pools.append(digit_pool)
    if use_symbols:
        char_pools.append(symbol_pool)

    if not char_pools:
        raise ValueError("At least one character set must be enabled.")

    # Build full allowed pool
    full_pool_chars = "".join(char_pools)
    if exclude_chars:
        full_pool_chars = "".join(c for c in full_pool_chars if c not in exclude_chars)

    if not full_pool_chars:
        raise ValueError("Character pool is empty after applying exclusions.")

    # Ensure at least one character from each enabled pool (that survived exclusion) is present
    password_chars: list[str] = []
    for pool in char_pools:
        filtered_pool = "".join(c for c in pool if c not in exclude_chars)
        if filtered_pool:
            password_chars.append(secrets.choice(filtered_pool))

    # Fill remaining length
    remaining_length = length - len(password_chars)
    if remaining_length < 0:
        # If length is smaller than number of active pools, truncate or adjust.
        # But length >= 4 and active pools <= 4, so this is generally safe.
        pass

    for _ in range(max(0, remaining_length)):
        password_chars.append(secrets.choice(full_pool_chars))

    # Shuffle cryptographically securely
    # secrets.SystemRandom() provides a secure Random instance supporting shuffle
    sys_rand = secrets.SystemRandom()
    sys_rand.shuffle(password_chars)

    return "".join(password_chars)


def generate_passphrase(
    num_words: int = 4,
    separator: str = "-",
    capitalize: bool = True,
    include_number: bool = False,
    wordlist: list[str] | None = None
) -> str:
    """Generate a human-memorable passphrase from a wordlist.

    Args:
        num_words: Number of words in passphrase.
        separator: Character separating words.
        capitalize: Capitalize each word.
        include_number: Append a random digit to one of the words or at the end.
        wordlist: Optional custom list of words.

    Returns:
        Passphrase string.

    Raises:
        ValueError: If num_words < 2 or wordlist is empty.
    """
    if num_words < 2:
        raise ValueError("Passphrase must contain at least 2 words.")

    wl = wordlist if wordlist is not None else DEFAULT_WORDLIST
    if not wl:
        raise ValueError("Wordlist cannot be empty.")

    chosen_words = [secrets.choice(wl) for _ in range(num_words)]

    if capitalize:
        chosen_words = [w.capitalize() for w in chosen_words]

    if include_number:
        # Pick a random word index and append a random digit 0-9
        idx = secrets.randbelow(len(chosen_words))
        digit = str(secrets.randbelow(10))
        chosen_words[idx] += digit

    return separator.join(chosen_words)
