from __future__ import annotations

import argparse
import sys

from smart_password.checker import evaluate_strength
from smart_password.generator import generate_passphrase, generate_password


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for smart-password-cli.

    Args:
        argv: Command-line arguments.

    Returns:
        Exit code (0 for success, non-zero for error).
    """
    parser = argparse.ArgumentParser(
        description="Smart Password CLI - Secure password generator & strength analyzer."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # 'generate' subcommand
    gen_parser = subparsers.add_parser("generate", help="Generate a secure random password.")
    gen_parser.add_argument("-l", "--length", type=int, default=16, help="Password length (default: 16)")
    gen_parser.add_argument("--no-upper", action="store_true", help="Exclude uppercase letters")
    gen_parser.add_argument("--no-lower", action="store_true", help="Exclude lowercase letters")
    gen_parser.add_argument("--no-digits", action="store_true", help="Exclude digits")
    gen_parser.add_argument("--no-symbols", action="store_true", help="Exclude symbols")
    gen_parser.add_argument("-x", "--exclude", type=str, default="", help="Specific characters to exclude")

    # 'passphrase' subcommand
    pass_parser = subparsers.add_parser("passphrase", help="Generate a memorable passphrase.")
    pass_parser.add_argument("-w", "--words", type=int, default=4, help="Number of words (default: 4)")
    pass_parser.add_argument("-s", "--separator", type=str, default="-", help="Word separator (default: '-')")
    pass_parser.add_argument("--no-capitalize", action="store_true", help="Do not capitalize words")
    pass_parser.add_argument("-n", "--number", action="store_true", help="Include a random number")

    # 'check' subcommand
    chk_parser = subparsers.add_parser("check", help="Evaluate password strength.")
    chk_parser.add_argument("password", type=str, help="Password string to evaluate")

    args = parser.parse_args(argv)

    try:
        if args.command == "generate":
            pwd = generate_password(
                length=args.length,
                use_uppercase=not args.no_upper,
                use_lowercase=not args.no_lower,
                use_digits=not args.no_digits,
                use_symbols=not args.no_symbols,
                exclude_chars=args.exclude
            )
            print(pwd)
            return 0

        elif args.command == "passphrase":
            phrase = generate_passphrase(
                num_words=args.words,
                separator=args.separator,
                capitalize=not args.no_capitalize,
                include_number=args.number
            )
            print(phrase)
            return 0

        elif args.command == "check":
            result = evaluate_strength(args.password)
            print(f"Password: {args.password}")
            print(f"Score (0-4): {result['score']}/4")
            print(f"Entropy: {result['entropy_bits']} bits")
            print(f"Estimated Crack Time: {result['crack_time_estimate']}")
            print(f"Common Password: {result['is_common']}")
            print("Feedback:")
            if result["feedback"]:
                for tip in result["feedback"]:
                    print(f"  - {tip}")
            else:
                print("  - None")
            return 0

    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
