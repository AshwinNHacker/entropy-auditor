"""A clean sample file that should produce zero findings."""

import os
import secrets


def generate_password_reset_token() -> str:
    """Uses the `secrets` module, which is CSPRNG-backed."""
    return secrets.token_urlsafe(32)


def generate_session_id() -> str:
    return secrets.token_hex(16)


def load_api_key() -> str:
    """Reads the credential from the environment instead of hardcoding it."""
    api_key = os.environ["EXAMPLE_API_KEY"]
    return api_key


def add(a: int, b: int) -> int:
    return a + b
