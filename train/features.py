"""Compatibility re-exports for scripts that import ``features`` from train/."""
from pathlib import Path
import sys

PROJECT_ROOT = str(Path(__file__).resolve().parents[1])
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from scanner.features import FEATURE_NAMES, KEYWORDS, METHODS, extract

__all__ = ["FEATURE_NAMES", "KEYWORDS", "METHODS", "extract"]