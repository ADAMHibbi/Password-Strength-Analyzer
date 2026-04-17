"""
patterns.py — Advanced Pattern Detection Engine
-------------------------------------------------
Detects common patterns that weaken passwords:
- Sequential characters (abc, 123)
- Repeated characters (aaa, 111)
- Keyboard walk patterns (qwerty, asdf)
- Leet-speak substitutions
- Date patterns
"""

import re
from typing import List, Tuple


# Common keyboard walk patterns (rows and adjacency)
KEYBOARD_ROWS = [
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "qwerty",
    "asdf",
    "zxcv",
    "1234567890",
    "!@#$%^&*()",
]

KEYBOARD_PATTERNS = [
    "qwerty", "qwertyuiop", "asdf", "asdfgh", "asdfghjkl",
    "zxcv", "zxcvbn", "zxcvbnm", "wasd", "hjkl",
    "1234", "12345", "123456", "1234567", "12345678",
    "9876", "98765", "987654", "9876543",
    "0987", "09876", "098765",
    "qazwsx", "wsxedc", "edcrfv", "rfvtgb",
    "tgbyhn", "yhnujm",
]

# Leet speak mapping (to detect obfuscated dictionary words)
LEET_MAP = {
    '0': 'o', '1': 'i', '1': 'l', '3': 'e',
    '4': 'a', '5': 's', '6': 'g', '7': 't',
    '8': 'b', '@': 'a', '!': 'i', '$': 's',
}


class PatternDetector:
    """Detects common patterns that reduce password strength."""

    def __init__(self):
        self.patterns_found: List[dict] = []

    def detect_all(self, password: str) -> Tuple[List[dict], int]:
        """
        Run all pattern checks and return a list of detected patterns
        plus a total penalty score (0–40).
        """
        self.patterns_found = []
        penalty = 0

        checks = [
            self._check_repeated_chars,
            self._check_sequential_chars,
            self._check_keyboard_patterns,
            self._check_date_patterns,
            self._check_leet_speak,
            self._check_palindrome,
            self._check_repeated_sequences,
        ]

        for check in checks:
            found, p = check(password)
            self.patterns_found.extend(found)
            penalty += p

        return self.patterns_found, min(penalty, 40)

    def _check_repeated_chars(self, password: str) -> Tuple[List[dict], int]:
        """Detect repeated character sequences: aaa, 111, zzz"""
        found = []
        penalty = 0
        # Find 3+ consecutive identical characters
        matches = re.findall(r'(.)\1{2,}', password)
        if matches:
            found.append({
                "type": "repeated_chars",
                "issue": f"Repeated characters detected: {', '.join(set(matches))}",
                "issue_ar": f"أحرف متكررة: {', '.join(set(matches))}",
                "severity": "high"
            })
            penalty += len(matches) * 5
        return found, min(penalty, 15)

    def _check_sequential_chars(self, password: str) -> Tuple[List[dict], int]:
        """Detect sequential characters: abc, xyz, 123, 987"""
        found = []
        penalty = 0
        lower = password.lower()

        # Check for sequential ascending sequences (3+ chars)
        for i in range(len(lower) - 2):
            a, b, c = ord(lower[i]), ord(lower[i+1]), ord(lower[i+2])
            if b - a == 1 and c - b == 1:
                seq = lower[i:i+3]
                found.append({
                    "type": "sequential",
                    "issue": f"Sequential pattern detected: '{seq}'",
                    "issue_ar": f"نمط تسلسلي: '{seq}'",
                    "severity": "medium"
                })
                penalty += 5
                break  # report once per direction

        # Check for sequential descending sequences
        for i in range(len(lower) - 2):
            a, b, c = ord(lower[i]), ord(lower[i+1]), ord(lower[i+2])
            if a - b == 1 and b - c == 1:
                seq = lower[i:i+3]
                found.append({
                    "type": "sequential_desc",
                    "issue": f"Descending sequence detected: '{seq}'",
                    "issue_ar": f"نمط تنازلي: '{seq}'",
                    "severity": "medium"
                })
                penalty += 5
                break

        return found, min(penalty, 15)

    def _check_keyboard_patterns(self, password: str) -> Tuple[List[dict], int]:
        """Detect keyboard walk patterns: qwerty, asdf, etc."""
        found = []
        penalty = 0
        lower = password.lower()

        for pattern in KEYBOARD_PATTERNS:
            if pattern in lower:
                found.append({
                    "type": "keyboard_pattern",
                    "issue": f"Keyboard pattern detected: '{pattern}'",
                    "issue_ar": f"نمط لوحة المفاتيح: '{pattern}'",
                    "severity": "high"
                })
                penalty += 10
                break  # report only first

        return found, min(penalty, 15)

    def _check_date_patterns(self, password: str) -> Tuple[List[dict], int]:
        """Detect common date patterns: 19XX, 20XX, DDMM, MMDD"""
        found = []
        penalty = 0

        date_patterns = [
            (r'(19|20)\d{2}', "Year pattern (19xx/20xx)"),
            (r'\b(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])\b', "Month-day pattern"),
            (r'\b(0[1-9]|[12]\d|3[01])(0[1-9]|1[0-2])\b', "Day-month pattern"),
        ]

        for pat, desc in date_patterns:
            if re.search(pat, password):
                found.append({
                    "type": "date_pattern",
                    "issue": f"Date pattern detected: {desc}",
                    "issue_ar": f"نمط تاريخ: {desc}",
                    "severity": "medium"
                })
                penalty += 5
                break

        return found, min(penalty, 10)

    def _check_leet_speak(self, password: str) -> Tuple[List[dict], int]:
        """Detect leet-speak substitutions hiding dictionary words"""
        found = []
        penalty = 0

        # Simple leet translation
        translated = password.lower()
        for leet, normal in LEET_MAP.items():
            translated = translated.replace(leet, normal)

        common_words = [
            "password", "admin", "login", "secret", "welcome",
            "letmein", "dragon", "master", "monkey", "sunshine"
        ]

        for word in common_words:
            if word in translated and word not in password.lower():
                found.append({
                    "type": "leet_speak",
                    "issue": f"Leet-speak substitution of common word: '{word}'",
                    "issue_ar": f"استبدال لغة ليت لكلمة شائعة: '{word}'",
                    "severity": "high"
                })
                penalty += 10
                break

        return found, min(penalty, 10)

    def _check_palindrome(self, password: str) -> Tuple[List[dict], int]:
        """Detect palindrome passwords (abba, 1221)"""
        found = []
        penalty = 0
        lower = password.lower()

        if len(lower) >= 4 and lower == lower[::-1]:
            found.append({
                "type": "palindrome",
                "issue": "Password is a palindrome (same forwards and backwards)",
                "issue_ar": "كلمة المرور متناظرة (تقرأ بنفس الطريقة في الاتجاهين)",
                "severity": "medium"
            })
            penalty += 5

        return found, penalty

    def _check_repeated_sequences(self, password: str) -> Tuple[List[dict], int]:
        """Detect repeated sub-sequences: abcabc, 123123"""
        found = []
        penalty = 0
        lower = password.lower()

        # Check if the first half equals the second half
        if len(lower) >= 6 and len(lower) % 2 == 0:
            half = len(lower) // 2
            if lower[:half] == lower[half:]:
                found.append({
                    "type": "repeated_sequence",
                    "issue": "Password is a repeated sequence (e.g., abcabc)",
                    "issue_ar": "كلمة المرور تسلسل متكرر",
                    "severity": "high"
                })
                penalty += 10

        return found, penalty
