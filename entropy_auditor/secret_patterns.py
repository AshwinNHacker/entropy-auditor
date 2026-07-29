"""
Regex patterns for well-known secret formats (API keys, tokens,
private keys, connection strings, etc).

This ruleset intentionally covers only formats with a distinctive,
low-false-positive signature (fixed prefixes, fixed lengths/charsets
issued by the vendor). Anything without a recognizable vendor format
falls to the generic "high-entropy assigned to a suspicious variable
name" rule in scanner.py, backed by entropy.py.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class SecretPattern:
    id: str
    description: str
    regex: str
    severity: str = "HIGH"
    tags: tuple[str, ...] = field(default_factory=tuple)


SECRET_PATTERNS: list[SecretPattern] = [
    SecretPattern(
        id="aws-access-key-id",
        description="AWS Access Key ID",
        regex=r"\b((?:AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16})\b",
        severity="CRITICAL",
        tags=("aws", "cloud"),
    ),
    SecretPattern(
        id="aws-secret-access-key",
        description="AWS Secret Access Key (assigned to a suspiciously-named variable)",
        regex=r"(?i)aws_?(secret)?_?(access)?_?key\s*[:=]\s*['\"]([A-Za-z0-9/+=]{40})['\"]",
        severity="CRITICAL",
        tags=("aws", "cloud"),
    ),
    SecretPattern(
        id="github-pat",
        description="GitHub Personal Access Token",
        regex=r"\b(ghp_[A-Za-z0-9]{36})\b",
        severity="CRITICAL",
        tags=("github", "vcs"),
    ),
    SecretPattern(
        id="github-oauth",
        description="GitHub OAuth Access Token",
        regex=r"\b(gho_[A-Za-z0-9]{36})\b",
        severity="CRITICAL",
        tags=("github", "vcs"),
    ),
    SecretPattern(
        id="github-fine-grained-pat",
        description="GitHub Fine-Grained Personal Access Token",
        regex=r"\b(github_pat_[A-Za-z0-9_]{22,255})\b",
        severity="CRITICAL",
        tags=("github", "vcs"),
    ),
    SecretPattern(
        id="gitlab-pat",
        description="GitLab Personal Access Token",
        regex=r"\b(glpat-[A-Za-z0-9\-_]{20})\b",
        severity="CRITICAL",
        tags=("gitlab", "vcs"),
    ),
    SecretPattern(
        id="slack-token",
        description="Slack Token",
        regex=r"\b(xox[baprs]-[0-9A-Za-z-]{10,72})\b",
        severity="HIGH",
        tags=("slack", "messaging"),
    ),
    SecretPattern(
        id="slack-webhook",
        description="Slack Webhook URL",
        regex=r"https://hooks\.slack\.com/services/T[0-9A-Za-z_]{8,10}/B[0-9A-Za-z_]{8,10}/[0-9A-Za-z_]{24}",
        severity="HIGH",
        tags=("slack", "messaging"),
    ),
    SecretPattern(
        id="stripe-live-key",
        description="Stripe Live Secret Key",
        regex=r"\b(sk_live_[0-9A-Za-z]{24,})\b",
        severity="CRITICAL",
        tags=("stripe", "payments"),
    ),
    SecretPattern(
        id="stripe-restricted-key",
        description="Stripe Restricted Key",
        regex=r"\b(rk_live_[0-9A-Za-z]{24,})\b",
        severity="CRITICAL",
        tags=("stripe", "payments"),
    ),
    SecretPattern(
        id="google-api-key",
        description="Google API Key",
        regex=r"\b(AIza[0-9A-Za-z\-_]{35})\b",
        severity="HIGH",
        tags=("google", "cloud"),
    ),
    SecretPattern(
        id="google-oauth-client-secret",
        description="Google OAuth Client Secret",
        regex=r"\b(GOCSPX-[0-9A-Za-z\-_]{28})\b",
        severity="HIGH",
        tags=("google", "cloud"),
    ),
    SecretPattern(
        id="twilio-api-key",
        description="Twilio API Key",
        regex=r"\b(SK[0-9a-fA-F]{32})\b",
        severity="HIGH",
        tags=("twilio", "messaging"),
    ),
    SecretPattern(
        id="sendgrid-api-key",
        description="SendGrid API Key",
        regex=r"\b(SG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43})\b",
        severity="HIGH",
        tags=("sendgrid", "email"),
    ),
    SecretPattern(
        id="npm-token",
        description="NPM Access Token",
        regex=r"\b(npm_[0-9A-Za-z]{36})\b",
        severity="HIGH",
        tags=("npm", "package-registry"),
    ),
    SecretPattern(
        id="jwt",
        description="JSON Web Token",
        regex=r"\b(eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{10,})\b",
        severity="MEDIUM",
        tags=("jwt", "auth"),
    ),
    SecretPattern(
        id="private-key-block",
        description="Embedded private key (PEM block)",
        regex=r"-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY( BLOCK)?-----",
        severity="CRITICAL",
        tags=("pki", "crypto"),
    ),
    SecretPattern(
        id="generic-connection-string",
        description="Database connection string with embedded credentials",
        regex=r"(?i)\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s'\"]+:[^@\s'\"]+@[^\s'\"/]+",
        severity="CRITICAL",
        tags=("database", "credentials"),
    ),
    SecretPattern(
        id="generic-api-key-assignment",
        description="Generic API key / secret / token assigned to a variable",
        regex=r"(?i)\b(api[_-]?key|secret[_-]?key|access[_-]?token|client[_-]?secret|auth[_-]?token)\b\s*[:=]\s*['\"]([A-Za-z0-9_\-+/=]{16,})['\"]",
        severity="MEDIUM",
        tags=("generic",),
    ),
    SecretPattern(
        id="basic-auth-in-url",
        description="Basic auth credentials embedded in a URL",
        regex=r"[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:'\"]+:[^/\s@'\"]+@[^\s'\"/]+",
        severity="HIGH",
        tags=("credentials", "url"),
    ),
]


def pattern_by_id(pattern_id: str) -> SecretPattern | None:
    for p in SECRET_PATTERNS:
        if p.id == pattern_id:
            return p
    return None
