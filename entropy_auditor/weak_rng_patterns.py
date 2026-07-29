"""
Weak / non-cryptographic randomness source detection.

This is the core differentiator of entropy-auditor: it is not enough
to know a hardcoded string is high-entropy. If a token, password,
session ID, API key, CSRF token, OTP, password-reset link, or crypto
salt/IV/key is *generated* using a non-cryptographic PRNG, it can be
predicted or brute-forced even though it "looks random" to a naive
entropy check on the output.

Each rule identifies a call to a statistically weak / predictable
randomness source. Severity is escalated by the scanner when the
call appears near security-sensitive context (variable names like
token, password, secret, session, csrf, otp, nonce, salt, iv, key,
reset, auth) within a small line window.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class WeakRngPattern:
    id: str
    language: str
    description: str
    regex: str
    recommendation: str
    base_severity: str = "MEDIUM"
    tags: tuple[str, ...] = field(default_factory=tuple)


# Keywords that, when found within CONTEXT_WINDOW lines of a weak-RNG
# call, indicate the random value is being used for something
# security sensitive -- and therefore escalate severity.
SECURITY_CONTEXT_KEYWORDS: tuple[str, ...] = (
    "token", "password", "passwd", "pwd", "secret", "session",
    "sessionid", "session_id", "csrf", "xsrf", "otp", "one_time",
    "one-time", "nonce", "salt", "iv", "initvector", "apikey",
    "api_key", "auth", "credential", "reset", "verification",
    "verify_code", "captcha", "signature", "sign", "uuid", "guid",
    "seed", "key", "cookie", "ticket", "temp_password", "tempkey",
)

CONTEXT_WINDOW = 4  # lines above/below to scan for security keywords

WEAK_RNG_PATTERNS: list[WeakRngPattern] = [
    # ---------------------------------------------------------- Python
    WeakRngPattern(
        id="py-random-module-call",
        language="python",
        description="Use of Python's `random` module (Mersenne Twister, not cryptographically secure)",
        regex=r"\brandom\.(random|randint|randrange|choice|choices|sample|shuffle|getrandbits|uniform)\s*\(",
        recommendation="Use the `secrets` module (`secrets.token_hex`, `secrets.token_urlsafe`, `secrets.choice`) "
                       "or `os.urandom` for anything security-sensitive.",
        tags=("python", "prng"),
    ),
    WeakRngPattern(
        id="py-random-seed-predictable",
        language="python",
        description="`random.seed()` called with a predictable value (time/pid), making all subsequent output reproducible",
        regex=r"random\.seed\(\s*(time\.time\(\)|os\.getpid\(\)|int\(time\.time\(\)\))?\s*\)",
        recommendation="Do not manually seed PRNGs used for security purposes. Use `secrets` / `os.urandom` instead, "
                       "which are seeded from the OS CSPRNG automatically.",
        base_severity="HIGH",
        tags=("python", "prng", "seeding"),
    ),
    WeakRngPattern(
        id="py-weak-hash-for-token",
        language="python",
        description="MD5/SHA1 used to derive a token/identifier (fast, collision-prone, not designed for token generation)",
        regex=r"hashlib\.(md5|sha1)\s*\(",
        recommendation="For unique token/session IDs use `secrets.token_hex()`. For password hashing use bcrypt/argon2/scrypt, never a bare fast hash.",
        tags=("python", "weak-hash"),
    ),
    # ------------------------------------------------------- JS/TS/Node
    WeakRngPattern(
        id="js-math-random",
        language="javascript",
        description="`Math.random()` is not cryptographically secure and is seedable/predictable in several engines",
        regex=r"Math\.random\s*\(\s*\)",
        recommendation="Use `crypto.getRandomValues()` in the browser or Node's `crypto.randomBytes()` / `crypto.randomUUID()`.",
        tags=("javascript", "typescript", "prng"),
    ),
    WeakRngPattern(
        id="js-insecure-uuid-lib",
        language="javascript",
        description="UUID generated without a CSPRNG-backed library call in a security-sensitive context",
        regex=r"\buuidv4\s*\(\s*\)|\buuid\.v4\s*\(\s*\)",
        recommendation="Confirm the UUID library sources entropy from `crypto.getRandomValues`/`crypto.randomBytes` "
                       "(modern `uuid` package does by default) -- flagged here only for manual review when used for tokens.",
        base_severity="LOW",
        tags=("javascript", "uuid"),
    ),
    # ----------------------------------------------------------- Java
    WeakRngPattern(
        id="java-util-random",
        language="java",
        description="`java.util.Random` is a linear congruential generator -- fully predictable from a few outputs",
        regex=r"\bnew\s+Random\s*\(",
        recommendation="Use `java.security.SecureRandom` for tokens, session IDs, keys, and password reset links.",
        tags=("java", "prng"),
    ),
    WeakRngPattern(
        id="java-random-seeded",
        language="java",
        description="`Random` seeded with a predictable/time-based value",
        regex=r"new\s+Random\s*\(\s*(System\.currentTimeMillis\(\)|\d+)\s*\)",
        recommendation="Use `SecureRandom` instead of seeding `Random` manually.",
        base_severity="HIGH",
        tags=("java", "prng", "seeding"),
    ),
    WeakRngPattern(
        id="java-math-random",
        language="java",
        description="`Math.random()` delegates to a shared, non-cryptographic `Random` instance",
        regex=r"Math\.random\s*\(\s*\)",
        recommendation="Use `java.security.SecureRandom` for anything security sensitive.",
        tags=("java", "prng"),
    ),
    # ------------------------------------------------------------- Go
    WeakRngPattern(
        id="go-math-rand",
        language="go",
        description="`math/rand` package is a deterministic PRNG, not suitable for secrets",
        regex=r"\brand\.(Int|Intn|Int31|Int31n|Int63|Int63n|Float32|Float64|Perm|Shuffle|Read)\s*\(",
        recommendation="Use `crypto/rand` instead of `math/rand` for tokens, keys, salts, and nonces.",
        tags=("go", "prng"),
    ),
    WeakRngPattern(
        id="go-rand-seed-time",
        language="go",
        description="`math/rand` seeded with wall-clock time -- reproducible/guessable within a small search space",
        regex=r"rand\.Seed\s*\(\s*time\.Now\(\)",
        recommendation="Switch to `crypto/rand`, which does not require (or accept) manual seeding.",
        base_severity="HIGH",
        tags=("go", "prng", "seeding"),
    ),
    # ------------------------------------------------------------ PHP
    WeakRngPattern(
        id="php-rand-mt_rand",
        language="php",
        description="`rand()`/`mt_rand()` are not cryptographically secure PRNGs",
        regex=r"\b(?<!\w)(mt_rand|rand)\s*\(",
        recommendation="Use `random_bytes()` / `random_int()` (PHP 7+), which are CSPRNG-backed.",
        tags=("php", "prng"),
    ),
    WeakRngPattern(
        id="php-uniqid-low-entropy",
        language="php",
        description="`uniqid()` is based on the system time in microseconds -- it is not random and is brute-forceable",
        regex=r"\buniqid\s*\(",
        recommendation="Never use `uniqid()` alone as a secret/token. Use `random_bytes()`/`bin2hex(random_bytes())`, "
                       "or combine with `random_int` and document why if used only as a non-secret unique id.",
        base_severity="HIGH",
        tags=("php", "prng"),
    ),
    # ----------------------------------------------------------- Ruby
    WeakRngPattern(
        id="ruby-random",
        language="ruby",
        description="`Random`/`rand` in Ruby uses a Mersenne Twister PRNG, not a CSPRNG",
        regex=r"\b(Random\.new|Random\.rand|(?<!Secure)\brand)\s*\(",
        recommendation="Use `SecureRandom` (`SecureRandom.hex`, `SecureRandom.uuid`, `SecureRandom.base64`) from Ruby's stdlib.",
        tags=("ruby", "prng"),
    ),
    # ------------------------------------------------------------- C/C++
    WeakRngPattern(
        id="c-rand",
        language="c",
        description="`rand()` (C stdlib) is a low-quality, predictable PRNG with a small period",
        regex=r"(?<!\w)rand\s*\(\s*\)",
        recommendation="Use a CSPRNG: `arc4random()` (BSD/macOS), `getrandom()`/`/dev/urandom` (Linux), "
                       "or `BCryptGenRandom` (Windows).",
        tags=("c", "cpp", "prng"),
    ),
    WeakRngPattern(
        id="c-srand-time",
        language="c",
        description="`srand(time(NULL))` seeds the PRNG with wall-clock time -- guessable to the second",
        regex=r"srand\s*\(\s*time\s*\(\s*(NULL|0)?\s*\)\s*\)",
        recommendation="Do not seed `rand()` with time for anything security-relevant; use a CSPRNG source instead.",
        base_severity="HIGH",
        tags=("c", "cpp", "prng", "seeding"),
    ),
    # ------------------------------------------------------------ C#
    WeakRngPattern(
        id="csharp-system-random",
        language="csharp",
        description="`System.Random` is a deterministic PRNG seeded from the system clock by default",
        regex=r"\bnew\s+Random\s*\(",
        recommendation="Use `System.Security.Cryptography.RandomNumberGenerator` "
                       "(`RandomNumberGenerator.Fill` / `GetBytes`) for security-sensitive values.",
        tags=("csharp", "prng"),
    ),
]


def patterns_for_language(language: str) -> list[WeakRngPattern]:
    return [p for p in WEAK_RNG_PATTERNS if p.language == language]


LANGUAGE_BY_EXTENSION: dict[str, str] = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".ts": "javascript",
    ".tsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".java": "java",
    ".go": "go",
    ".php": "php",
    ".rb": "ruby",
    ".c": "c",
    ".h": "c",
    ".cc": "c",
    ".cpp": "c",
    ".cxx": "c",
    ".hpp": "c",
    ".cs": "csharp",
}
