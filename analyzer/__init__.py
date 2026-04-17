"""
Password Analyzer Package
--------------------------
Modular password strength analysis engine.
"""

from .core import PasswordAnalyzer
from .entropy import calculate_entropy, interpret_entropy
from .patterns import PatternDetector

__all__ = ["PasswordAnalyzer", "calculate_entropy", "interpret_entropy", "PatternDetector"]
