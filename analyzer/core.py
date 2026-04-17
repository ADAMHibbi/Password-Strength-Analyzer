"""
core.py — Password Strength Analysis Engine
---------------------------------------------
Main analysis class that coordinates all checks:
- Length scoring
- Character variety scoring
- Pattern detection penalties
- Common password checks
- Entropy calculation
- Final scoring and feedback generation
"""

import os
import re
from pathlib import Path
from typing import List, Dict, Any

from .entropy import calculate_entropy, interpret_entropy
from .patterns import PatternDetector


# Path to common passwords file (relative to this module's package)
COMMON_PASSWORDS_PATH = Path(__file__).parent.parent / "common_passwords.txt"


def _load_common_passwords() -> set:
    """Load the common passwords list from disk into a set for O(1) lookup."""
    try:
        with open(COMMON_PASSWORDS_PATH, "r", encoding="utf-8") as f:
            return {line.strip().lower() for line in f if line.strip()}
    except FileNotFoundError:
        return set()


# Load once at module level
COMMON_PASSWORDS: set = _load_common_passwords()


class PasswordAnalyzer:
    """
    Main password strength analyzer.

    Usage:
        analyzer = PasswordAnalyzer()
        result = analyzer.analyze("MyP@ssw0rd!")
    """

    def __init__(self):
        self.pattern_detector = PatternDetector()

    def analyze(self, password: str) -> Dict[str, Any]:
        """
        Perform a full analysis of the given password.

        Returns a dict containing:
            - score (int): 0–100
            - label (str): Weak / Medium / Strong / Very Strong
            - label_ar (str): Arabic label
            - entropy (float): entropy in bits
            - entropy_interpretation (dict)
            - issues (list): list of identified problems
            - suggestions (list): list of improvement tips
            - breakdown (dict): score breakdown by category
            - is_common (bool): whether it's a known common password
        """
        if not password:
            return self._empty_result()

        score = 0
        issues: List[Dict[str, str]] = []
        suggestions: List[Dict[str, str]] = []
        breakdown: Dict[str, int] = {}

        # ── 1. Common password check ──────────────────────────────────────
        is_common = password.lower() in COMMON_PASSWORDS
        if is_common:
            issues.append({
                "issue": "⚠️  This is a well-known common password",
                "issue_ar": "⚠️  هذه كلمة مرور شائعة معروفة",
                "severity": "critical"
            })
            suggestions.append({
                "suggestion": "Avoid any password from common lists — use a passphrase or random characters",
                "suggestion_ar": "تجنب أي كلمة مرور من القوائم الشائعة — استخدم عبارة مرور أو أحرف عشوائية"
            })

        # ── 2. Length scoring (max 30 pts) ────────────────────────────────
        length = len(password)
        if length < 6:
            length_score = 0
            issues.append({
                "issue": f"Too short ({length} characters). Minimum recommended: 12",
                "issue_ar": f"قصيرة جداً ({length} أحرف). الحد الأدنى الموصى به: 12",
                "severity": "critical"
            })
            suggestions.append({
                "suggestion": "Use at least 12 characters for basic security",
                "suggestion_ar": "استخدم 12 حرفاً على الأقل للأمان الأساسي"
            })
        elif length < 8:
            length_score = 8
            issues.append({
                "issue": f"Short password ({length} characters). Recommended: 12+",
                "issue_ar": f"كلمة مرور قصيرة ({length} أحرف). يوصى بـ 12+",
                "severity": "high"
            })
            suggestions.append({
                "suggestion": "Extend to at least 12 characters",
                "suggestion_ar": "قم بالتمديد إلى 12 حرفاً على الأقل"
            })
        elif length < 12:
            length_score = 15
            suggestions.append({
                "suggestion": "Consider extending to 12+ characters for stronger security",
                "suggestion_ar": "فكر في التمديد إلى 12+ حرفاً لأمان أقوى"
            })
        elif length < 16:
            length_score = 22
        elif length < 20:
            length_score = 27
        else:
            length_score = 30

        breakdown["length"] = length_score
        score += length_score

        # ── 3. Character variety (max 40 pts) ─────────────────────────────
        has_lower = bool(re.search(r'[a-z]', password))
        has_upper = bool(re.search(r'[A-Z]', password))
        has_digit = bool(re.search(r'\d', password))
        has_symbol = bool(re.search(r'[!@#$%^&*()_+\-=\[\]{}|;:\'",.<>?/\\`~]', password))

        variety_score = 0

        if has_lower:
            variety_score += 10
        else:
            issues.append({
                "issue": "No lowercase letters",
                "issue_ar": "لا توجد أحرف صغيرة",
                "severity": "medium"
            })
            suggestions.append({
                "suggestion": "Add lowercase letters (a–z)",
                "suggestion_ar": "أضف أحرفاً صغيرة (a–z)"
            })

        if has_upper:
            variety_score += 10
        else:
            issues.append({
                "issue": "No uppercase letters",
                "issue_ar": "لا توجد أحرف كبيرة",
                "severity": "medium"
            })
            suggestions.append({
                "suggestion": "Add uppercase letters (A–Z)",
                "suggestion_ar": "أضف أحرفاً كبيرة (A–Z)"
            })

        if has_digit:
            variety_score += 10
        else:
            issues.append({
                "issue": "No digits",
                "issue_ar": "لا توجد أرقام",
                "severity": "medium"
            })
            suggestions.append({
                "suggestion": "Include numbers (0–9) for added complexity",
                "suggestion_ar": "أضف أرقاماً (0–9) لزيادة التعقيد"
            })

        if has_symbol:
            variety_score += 10
        else:
            issues.append({
                "issue": "No special symbols",
                "issue_ar": "لا توجد رموز خاصة",
                "severity": "medium"
            })
            suggestions.append({
                "suggestion": "Add special characters like !@#$%^&* for maximum strength",
                "suggestion_ar": "أضف رموزاً خاصة مثل !@#$%^&* لأقصى قوة"
            })

        breakdown["variety"] = variety_score
        score += variety_score

        # ── 4. Pattern detection (max –40 penalty) ────────────────────────
        patterns_found, pattern_penalty = self.pattern_detector.detect_all(password)
        for pattern in patterns_found:
            issues.append({
                "issue": pattern["issue"],
                "issue_ar": pattern.get("issue_ar", pattern["issue"]),
                "severity": pattern.get("severity", "medium")
            })

        if pattern_penalty > 0:
            breakdown["pattern_penalty"] = -pattern_penalty
            score -= pattern_penalty
            if any(p["type"] == "keyboard_pattern" for p in patterns_found):
                suggestions.append({
                    "suggestion": "Avoid keyboard walks like 'qwerty' or '12345'",
                    "suggestion_ar": "تجنب الأنماط على لوحة المفاتيح مثل 'qwerty' أو '12345'"
                })
            if any(p["type"] == "repeated_chars" for p in patterns_found):
                suggestions.append({
                    "suggestion": "Avoid repeating the same character (e.g., 'aaa', '111')",
                    "suggestion_ar": "تجنب تكرار نفس الحرف مثل 'aaa' أو '111'"
                })
            if any(p["type"] == "sequential" for p in patterns_found):
                suggestions.append({
                    "suggestion": "Avoid sequential characters like 'abc' or '123'",
                    "suggestion_ar": "تجنب الأحرف المتسلسلة مثل 'abc' أو '123'"
                })
        else:
            breakdown["pattern_penalty"] = 0

        # ── 5. Entropy bonus (max 30 pts) ─────────────────────────────────
        entropy = calculate_entropy(password)
        entropy_info = interpret_entropy(entropy)

        if entropy >= 100:
            entropy_score = 30
        elif entropy >= 80:
            entropy_score = 25
        elif entropy >= 60:
            entropy_score = 18
        elif entropy >= 40:
            entropy_score = 10
        elif entropy >= 28:
            entropy_score = 5
        else:
            entropy_score = 0

        breakdown["entropy_bonus"] = entropy_score
        score += entropy_score

        # ── 6. Common password override ───────────────────────────────────
        if is_common:
            score = min(score, 10)

        # ── 7. Clamp and label ────────────────────────────────────────────
        score = max(0, min(100, score))

        label, label_ar, color = self._score_to_label(score)

        # ── 8. Build suggestions if none present ──────────────────────────
        if not suggestions:
            suggestions.append({
                "suggestion": "Great job! Consider using a password manager to store it safely.",
                "suggestion_ar": "عمل رائع! فكر في استخدام مدير كلمات مرور لتخزينه بأمان."
            })

        # Deduplicate suggestions by text
        seen = set()
        unique_suggestions = []
        for s in suggestions:
            key = s["suggestion"]
            if key not in seen:
                seen.add(key)
                unique_suggestions.append(s)

        return {
            "score": score,
            "label": label,
            "label_ar": label_ar,
            "color": color,
            "entropy": entropy,
            "entropy_interpretation": entropy_info,
            "is_common": is_common,
            "length": length,
            "has_lower": has_lower,
            "has_upper": has_upper,
            "has_digit": has_digit,
            "has_symbol": has_symbol,
            "issues": issues,
            "suggestions": unique_suggestions,
            "breakdown": breakdown,
            "patterns_found": patterns_found,
        }

    def _score_to_label(self, score: int):
        """Map numeric score to strength label."""
        if score < 20:
            return "Weak", "ضعيف", "#ef4444"
        elif score < 40:
            return "Fair", "مقبول", "#f97316"
        elif score < 60:
            return "Medium", "متوسط", "#eab308"
        elif score < 80:
            return "Strong", "قوي", "#22c55e"
        else:
            return "Very Strong", "قوي جداً", "#06b6d4"

    def _empty_result(self) -> Dict[str, Any]:
        """Return a safe empty result for empty input."""
        return {
            "score": 0,
            "label": "None",
            "label_ar": "لا شيء",
            "color": "#6b7280",
            "entropy": 0.0,
            "entropy_interpretation": interpret_entropy(0),
            "is_common": False,
            "length": 0,
            "has_lower": False,
            "has_upper": False,
            "has_digit": False,
            "has_symbol": False,
            "issues": [{"issue": "No password provided", "issue_ar": "لم يتم إدخال كلمة مرور", "severity": "critical"}],
            "suggestions": [{"suggestion": "Please enter a password to analyze.", "suggestion_ar": "الرجاء إدخال كلمة مرور للتحليل."}],
            "breakdown": {},
            "patterns_found": [],
        }
