"""
entropy-auditor
================

A static-analysis tool that audits source code for:

1. Hardcoded secrets found via Shannon-entropy analysis of string
   literals (not just regex-matched known token formats).
2. Weak / predictable randomness sources used in security-sensitive
   contexts (session tokens, passwords, API keys, CSRF tokens, OTPs,
   nonces, salts, password-reset links, etc.) across Python, JS/TS,
   Java, Go, PHP, Ruby, C/C++ and C#.

Most secret scanners (gitleaks, trufflehog, detect-secrets) stop at
"is this string high-entropy / does it match a known key format".
They do not tell you *why* a "random" token is guessable in the
first place -- e.g. ``Math.random()`` used to build a password-reset
token, or ``random.seed(time.time())`` used to seed a PRNG that
generates API keys. entropy-auditor closes that gap.
"""

__version__ = "1.0.0"
