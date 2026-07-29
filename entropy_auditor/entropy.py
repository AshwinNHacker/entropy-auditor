"""
Shannon-entropy based high-entropy string detection.

The approach mirrors the technique popularized by trufflehog/gitleaks:
scan string literals, restrict to plausible secret-charsets (base64,
hex, base62), compute Shannon entropy over that charset, and flag
strings whose entropy exceeds an empirically-chosen threshold for
their length and charset.

Entropy alone is a heuristic -- it is combined elsewhere (scanner.py)
with contextual signals (variable name, assignment target, surrounding
comments) to reduce false positives on things like UUIDs used as
non-secret identifiers, minified code, or lorem-ipsum test fixtures.
"""

from __future__ import annotations

import math
import re
import string
from dataclasses import dataclass
from enum import Enum


class Charset(str, Enum):
    BASE64 = "base64"
    HEX = "hex"
    BASE62 = "base62"


CHARSETS: dict[Charset, str] = {
    Charset.BASE64: string.ascii_uppercase + string.ascii_lowercase + string.digits + "+/=",
    Charset.HEX: "0123456789abcdefABCDEF",
    Charset.BASE62: string.ascii_uppercase + string.ascii_lowercase + string.digits,
}

# Below this length, entropy is statistically meaningless (too few
# samples to estimate a distribution) so we simply don't flag it.
MIN_CANDIDATE_LENGTH = 12

# Empirically tuned thresholds (bits/char). Random base64 tops out
# around ~6 bits/char theoretical max but real secrets (which pass
# through URL-safe alphabets, checksums, etc.) typically land 4.3-5.5.
# Hex secrets are bounded by log2(16)=4 bits/char theoretical max;
# genuine random hex commonly lands 2.8-3.5 for the lengths we see in
# code (32-64 char hex tokens/hashes).
DEFAULT_THRESHOLDS: dict[Charset, float] = {
    Charset.BASE64: 4.5,
    Charset.HEX: 3.0,
    Charset.BASE62: 4.0,
}

# String literal extraction: single/double quoted, with escapes.
_STRING_LITERAL_RE = re.compile(
    r"""(?P<q>['"])(?P<body>(?:\\.|(?!(?P=q)).)*)(?P=q)""",
    re.DOTALL,
)

_HEX_ONLY_RE = re.compile(r"^[0-9a-fA-F]+$")
_BASE64ISH_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
_BASE62_RE = re.compile(r"^[A-Za-z0-9]+$")

# Skip obvious non-secrets: file paths, URLs without creds, import
# paths, CSS classes, sentences with spaces, etc.
_NOISE_RE = re.compile(
    r"^(https?://|www\.|/|\./|\.\./|[a-zA-Z_][\w.]*\.(py|js|ts|go|rb|java|php|json|ya?ml|txt|md|css|html)$)"
)


@dataclass
class EntropyFinding:
    value: str
    entropy: float
    charset: Charset
    threshold: float

    @property
    def exceeds_threshold(self) -> bool:
        return self.entropy >= self.threshold


def shannon_entropy(data: str) -> float:
    """Classic Shannon entropy in bits/character."""
    if not data:
        return 0.0
    freq: dict[str, int] = {}
    for ch in data:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(data)
    entropy = 0.0
    for count in freq.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def classify_charset(candidate: str) -> Charset | None:
    """Best-guess charset classification for a candidate string."""
    if _HEX_ONLY_RE.match(candidate):
        return Charset.HEX
    if _BASE64ISH_RE.match(candidate) and ("+" in candidate or "/" in candidate or candidate.endswith("=")):
        return Charset.BASE64
    if _BASE62_RE.match(candidate):
        return Charset.BASE62
    return None


def _looks_like_noise(candidate: str) -> bool:
    if " " in candidate or "\t" in candidate:
        return True
    if _NOISE_RE.match(candidate):
        return True
    # Repetition heuristic: "aaaaaaaaaaaa" or "000000000000" style
    # placeholders have low real entropy anyway and will fail the
    # threshold naturally, but this short-circuits cheaply.
    return len(set(candidate)) <= 2


def extract_string_literals(line: str) -> list[str]:
    """Pull quoted string literal bodies out of a line of source code."""
    return [m.group("body") for m in _STRING_LITERAL_RE.finditer(line)]


def analyze_candidate(
    candidate: str,
    thresholds: dict[Charset, float] | None = None,
    min_length: int = MIN_CANDIDATE_LENGTH,
) -> EntropyFinding | None:
    """Analyze a single string; return an EntropyFinding if it looks
    like a high-entropy secret, else None."""
    thresholds = thresholds or DEFAULT_THRESHOLDS
    if len(candidate) < min_length or _looks_like_noise(candidate):
        return None
    charset = classify_charset(candidate)
    if charset is None:
        return None
    entropy = shannon_entropy(candidate)
    threshold = thresholds.get(charset, 4.0)
    finding = EntropyFinding(value=candidate, entropy=entropy, charset=charset, threshold=threshold)
    return finding if finding.exceeds_threshold else None


def analyze_line(
    line: str,
    thresholds: dict[Charset, float] | None = None,
    min_length: int = MIN_CANDIDATE_LENGTH,
) -> list[EntropyFinding]:
    """Extract all string literals from a source line and return
    high-entropy findings among them."""
    findings = []
    for literal in extract_string_literals(line):
        result = analyze_candidate(literal, thresholds=thresholds, min_length=min_length)
        if result:
            findings.append(result)
    return findings
