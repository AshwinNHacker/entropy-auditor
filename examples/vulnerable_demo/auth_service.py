"""
Toy "auth service" for demonstrating entropy-auditor.

Every pattern below is a real, common mistake seen in production
codebases. Run `entropy-auditor scan examples/vulnerable_demo` from
the repo root to see them all flagged.
"""

import hashlib
import random
import time

STRIPE_SECRET_KEY = "sk_live_4eC39HqLyjWDarjtT1zdp7dc"
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
DB_URL = "postgresql://svc_user:hunter2ProdPass@prod-db.internal:5432/app"


def create_password_reset_token(user_email: str) -> str:
    """BUG: Math-style PRNG seeded with time -> guessable reset tokens."""
    random.seed(time.time())
    return "".join(random.choice("0123456789abcdef") for _ in range(24))


def create_session_id(user_id: int) -> str:
    """BUG: MD5 of a predictable value is not a safe session identifier."""
    return hashlib.md5(f"{user_id}-{time.time()}".encode()).hexdigest()


def create_api_key_for_partner(partner_name: str) -> str:
    """BUG: `random` (Mersenne Twister) is not a CSPRNG."""
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    return "".join(random.choices(alphabet, k=32))
