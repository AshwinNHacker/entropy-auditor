"""Intentionally vulnerable sample file used by the test suite and demos.

DO NOT use any pattern in this file in real code.
"""

import hashlib
import random
import time

AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
STRIPE_SECRET_KEY = "sk_live_4eC39HqLyjWDarjtT1zdp7dc"
DATABASE_URL = "postgres://admin:S3cr3tP4ss@db.internal:5432/prod"

# Hardcoded high-entropy value with no recognizable vendor prefix.
SIGNING_SECRET = "3n8f2Kx9pQzL7vR4tYw1Bc6HjM0aZsUeXdNq5oGiP"


def generate_password_reset_token(user_id: int) -> str:
    """Weak: uses the non-cryptographic `random` module to build a
    password-reset token that an attacker could brute-force/predict."""
    random.seed(time.time())
    token = "".join(random.choice("0123456789abcdef") for _ in range(32))
    return token


def generate_session_id() -> str:
    """Weak: MD5 of a predictable value used as a session identifier."""
    raw = f"{time.time()}"
    return hashlib.md5(raw.encode()).hexdigest()


def generate_api_key() -> str:
    return "".join(random.choices("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", k=24))
