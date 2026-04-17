"""
entropy.py — Shannon Entropy & Character Space Calculator
----------------------------------------------------------
Entropy measures the unpredictability of a password.
Higher entropy = harder to brute-force.
"""

import math
from collections import Counter


def calculate_charset_size(password: str) -> int:
    """
    Calculate the effective character set size used in the password.
    Returns the number of possible characters (pool size).
    """
    pool = 0
    if any(c.islower() for c in password):
        pool += 26      # a-z
    if any(c.isupper() for c in password):
        pool += 26      # A-Z
    if any(c.isdigit() for c in password):
        pool += 10      # 0-9
    # Common symbols on a standard keyboard
    symbols = set('!"#$%&\'()*+,-./:;<=>?@[\\]^_`{|}~')
    if any(c in symbols for c in password):
        pool += 32      # standard printable symbols
    return pool if pool > 0 else 1


def calculate_entropy(password: str) -> float:
    """
    Calculate password entropy using two methods and return the higher value:
    1. Charset-based entropy: log2(pool^length)
    2. Shannon entropy: -sum(p * log2(p)) for character frequencies

    Returns entropy in bits (float, rounded to 2 decimal places).
    """
    if not password:
        return 0.0

    # Method 1: Charset-based (theoretical maximum)
    pool = calculate_charset_size(password)
    charset_entropy = len(password) * math.log2(pool)

    # Method 2: Shannon entropy (based on actual character distribution)
    freq = Counter(password)
    total = len(password)
    shannon = -sum(
        (count / total) * math.log2(count / total)
        for count in freq.values()
    )
    # Scale Shannon to a comparable bits value
    shannon_scaled = shannon * total

    # Use the lower of the two to be conservative (penalizes repetition)
    entropy = min(charset_entropy, max(shannon_scaled, charset_entropy * 0.5))
    return round(entropy, 2)


def interpret_entropy(entropy: float) -> dict:
    """
    Interpret entropy value and return a human-readable assessment.

    Returns a dict with:
        - label: descriptive label
        - description: explanation
        - color: UI color hint (for web display)
    """
    if entropy < 28:
        return {
            "label": "Very Weak",
            "label_ar": "ضعيف جداً",
            "description": "Crackable instantly",
            "description_ar": "يمكن اختراقه فوراً",
            "color": "#ef4444",
            "icon": "💀"
        }
    elif entropy < 36:
        return {
            "label": "Weak",
            "label_ar": "ضعيف",
            "description": "Crackable in seconds",
            "description_ar": "يمكن اختراقه في ثوانٍ",
            "color": "#f97316",
            "icon": "⚠️"
        }
    elif entropy < 60:
        return {
            "label": "Moderate",
            "label_ar": "متوسط",
            "description": "Crackable with effort",
            "description_ar": "يحتاج جهداً للاختراق",
            "color": "#eab308",
            "icon": "🔶"
        }
    elif entropy < 80:
        return {
            "label": "Strong",
            "label_ar": "قوي",
            "description": "Would take years to crack",
            "description_ar": "يستغرق سنوات للاختراق",
            "color": "#22c55e",
            "icon": "✅"
        }
    elif entropy < 100:
        return {
            "label": "Very Strong",
            "label_ar": "قوي جداً",
            "description": "Practically uncrackable",
            "description_ar": "يكاد يكون غير قابل للاختراق",
            "color": "#06b6d4",
            "icon": "🛡️"
        }
    else:
        return {
            "label": "Fortress",
            "label_ar": "حصن منيع",
            "description": "Uncrackable with current technology",
            "description_ar": "لا يمكن اختراقه بالتكنولوجيا الحالية",
            "color": "#8b5cf6",
            "icon": "🏰"
        }
