#!/usr/bin/env python3
"""
cli.py — Interactive Command-Line Password Analyzer
-----------------------------------------------------
Usage:
    python cli.py
    python cli.py --lang ar        # Arabic output
    python cli.py --batch          # Analyze multiple passwords
"""

import argparse
import getpass
import sys
import os

# ── Terminal color codes ──────────────────────────────────────────────────────
RESET   = "\033[0m"
BOLD    = "\033[1m"
RED     = "\033[91m"
ORANGE  = "\033[33m"
YELLOW  = "\033[93m"
GREEN   = "\033[92m"
CYAN    = "\033[96m"
BLUE    = "\033[94m"
MAGENTA = "\033[95m"
GRAY    = "\033[90m"
WHITE   = "\033[97m"


def colorize_score(score: int) -> str:
    """Return ANSI colored score string."""
    if score < 20:
        color = RED
    elif score < 40:
        color = ORANGE
    elif score < 60:
        color = YELLOW
    elif score < 80:
        color = GREEN
    else:
        color = CYAN
    return f"{color}{BOLD}{score}/100{RESET}"


def draw_strength_bar(score: int, width: int = 40) -> str:
    """Draw an ASCII strength bar with color."""
    filled = int((score / 100) * width)
    empty  = width - filled

    if score < 20:
        bar_color = RED
        char = "█"
    elif score < 40:
        bar_color = ORANGE
        char = "█"
    elif score < 60:
        bar_color = YELLOW
        char = "█"
    elif score < 80:
        bar_color = GREEN
        char = "█"
    else:
        bar_color = CYAN
        char = "█"

    bar = f"{bar_color}{char * filled}{GRAY}{'░' * empty}{RESET}"
    return f"[{bar}]"


def print_header():
    print(f"\n{CYAN}{BOLD}")
    print("╔══════════════════════════════════════════════════╗")
    print("║        🔐  Password Strength Analyzer  🔐        ║")
    print("║           Cybersecurity Analysis Tool            ║")
    print("╚══════════════════════════════════════════════════╝")
    print(f"{RESET}")


def print_separator(char="─", width=52):
    print(f"{GRAY}{char * width}{RESET}")


def print_result(result: dict, lang: str = "en"):
    """Pretty-print analysis result to terminal."""
    score = result["score"]
    label = result["label_ar"] if lang == "ar" else result["label"]
    entropy = result["entropy"]
    entropy_info = result["entropy_interpretation"]

    print_separator("═")
    print(f"\n  {BOLD}📊 Analysis Results{RESET}\n")

    # Score & Strength
    print(f"  {BOLD}Strength:{RESET}  {CYAN}{BOLD}{label}{RESET}")
    print(f"  {BOLD}Score:   {RESET}  {colorize_score(score)}")
    print(f"  {BOLD}Bar:     {RESET}  {draw_strength_bar(score)}")

    # Length
    length = result["length"]
    length_color = GREEN if length >= 12 else (YELLOW if length >= 8 else RED)
    print(f"  {BOLD}Length:  {RESET}  {length_color}{length} characters{RESET}")

    # Entropy
    entropy_label = entropy_info["label_ar"] if lang == "ar" else entropy_info["label"]
    entropy_desc  = entropy_info["description_ar"] if lang == "ar" else entropy_info["description"]
    print(f"  {BOLD}Entropy: {RESET}  {entropy_info['icon']} {MAGENTA}{entropy:.2f} bits{RESET}  ({entropy_label} — {entropy_desc})")

    # Character types
    print(f"\n  {BOLD}Character Types:{RESET}")
    checks = [
        ("Lowercase (a-z)", result["has_lower"]),
        ("Uppercase (A-Z)", result["has_upper"]),
        ("Digits    (0-9)", result["has_digit"]),
        ("Symbols (!@#...)", result["has_symbol"]),
    ]
    for name, present in checks:
        icon = f"{GREEN}✓{RESET}" if present else f"{RED}✗{RESET}"
        print(f"    {icon}  {name}")

    # Common password warning
    if result.get("is_common"):
        print(f"\n  {RED}{BOLD}⚠  WARNING: This is a known common password!{RESET}")

    # Issues
    issues = result.get("issues", [])
    if issues:
        print(f"\n  {BOLD}🚨 Issues Found:{RESET}")
        severity_colors = {"critical": RED, "high": ORANGE, "medium": YELLOW, "low": GRAY}
        for item in issues:
            text = item.get("issue_ar") if lang == "ar" else item.get("issue", "")
            severity = item.get("severity", "medium")
            color = severity_colors.get(severity, YELLOW)
            print(f"    {color}•{RESET}  {text}")

    # Suggestions
    suggestions = result.get("suggestions", [])
    if suggestions:
        print(f"\n  {BOLD}💡 Suggestions:{RESET}")
        for item in suggestions:
            text = item.get("suggestion_ar") if lang == "ar" else item.get("suggestion", "")
            print(f"    {GREEN}→{RESET}  {text}")

    # Score breakdown
    breakdown = result.get("breakdown", {})
    if breakdown:
        print(f"\n  {BOLD}📈 Score Breakdown:{RESET}")
        labels = {
            "length":          "Length bonus",
            "variety":         "Character variety",
            "pattern_penalty": "Pattern penalty",
            "entropy_bonus":   "Entropy bonus",
        }
        for key, pts in breakdown.items():
            name = labels.get(key, key)
            color = RED if pts < 0 else GREEN
            sign = "+" if pts >= 0 else ""
            print(f"    {GRAY}{name:<22}{RESET}  {color}{sign}{pts} pts{RESET}")

    print(f"\n{print_separator()}")
    print()


def run_interactive(lang: str = "en"):
    """Run the interactive CLI loop."""
    print_header()

    ar_mode = lang == "ar"

    while True:
        try:
            prompt = "  أدخل كلمة المرور (أو 'خروج' للخروج): " if ar_mode \
                     else "  Enter password to analyze (or 'quit' to exit): "

            password = getpass.getpass(prompt=f"{BOLD}{prompt}{RESET}")
        except (KeyboardInterrupt, EOFError):
            print(f"\n\n  {GRAY}Goodbye! Stay secure. 🔐{RESET}\n")
            sys.exit(0)

        if password.lower() in ("quit", "exit", "q", "خروج"):
            print(f"\n  {GRAY}Goodbye! Stay secure. 🔐{RESET}\n")
            break

        if not password:
            print(f"  {YELLOW}⚠  No password entered. Try again.{RESET}\n")
            continue

        from analyzer import PasswordAnalyzer
        analyzer = PasswordAnalyzer()
        result = analyzer.analyze(password)
        print_result(result, lang=lang)

        again = input(f"  Analyze another password? (y/n): ").strip().lower()
        if again not in ("y", "yes"):
            print(f"\n  {GRAY}Goodbye! Stay secure. 🔐{RESET}\n")
            break


def run_batch(lang: str = "en"):
    """Read passwords from stdin, one per line, and analyze each."""
    print_header()
    print(f"  {GRAY}Batch mode: reading passwords from stdin...{RESET}\n")
    from analyzer import PasswordAnalyzer
    analyzer = PasswordAnalyzer()

    for line in sys.stdin:
        password = line.rstrip("\n")
        if not password:
            continue
        # Mask for display
        masked = password[:2] + "*" * (len(password) - 2) if len(password) > 2 else "**"
        print(f"  {BOLD}Password:{RESET} {masked}")
        result = analyzer.analyze(password)
        print_result(result, lang=lang)


def main():
    parser = argparse.ArgumentParser(
        description="🔐 Password Strength Analyzer CLI",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python cli.py                   # Interactive mode (English)
  python cli.py --lang ar         # Interactive mode (Arabic)
  python cli.py --batch           # Batch mode (read from stdin)
  echo "mypassword" | python cli.py --batch
        """
    )
    parser.add_argument(
        "--lang", choices=["en", "ar"], default="en",
        help="Output language: en (English) or ar (Arabic)"
    )
    parser.add_argument(
        "--batch", action="store_true",
        help="Read passwords from stdin (one per line)"
    )
    args = parser.parse_args()

    if args.batch:
        run_batch(lang=args.lang)
    else:
        run_interactive(lang=args.lang)


if __name__ == "__main__":
    main()
