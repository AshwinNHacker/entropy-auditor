import re

from entropy_auditor.weak_rng_patterns import (
    LANGUAGE_BY_EXTENSION,
    WEAK_RNG_PATTERNS,
    patterns_for_language,
)


def test_all_patterns_compile():
    for p in WEAK_RNG_PATTERNS:
        re.compile(p.regex)


def test_pattern_ids_are_unique():
    ids = [p.id for p in WEAK_RNG_PATTERNS]
    assert len(ids) == len(set(ids))


def test_python_random_call_matches():
    patterns = patterns_for_language("python")
    line = "token = ''.join(random.choice(chars) for _ in range(20))"
    assert any(re.search(p.regex, line) for p in patterns)


def test_python_secrets_module_not_flagged():
    patterns = patterns_for_language("python")
    line = "token = secrets.token_urlsafe(32)"
    assert not any(re.search(p.regex, line) for p in patterns)


def test_js_math_random_matches():
    patterns = patterns_for_language("javascript")
    line = "const sessionId = Math.random().toString(36).substring(2);"
    assert any(p.id == "js-math-random" and re.search(p.regex, line) for p in patterns)


def test_js_crypto_getrandomvalues_not_flagged():
    patterns = patterns_for_language("javascript")
    line = "const buf = crypto.getRandomValues(new Uint8Array(32));"
    assert not any(re.search(p.regex, line) for p in patterns)


def test_java_new_random_matches():
    patterns = patterns_for_language("java")
    line = "Random rnd = new Random();"
    assert any(p.id == "java-util-random" and re.search(p.regex, line) for p in patterns)


def test_java_securerandom_not_flagged_by_util_random_rule():
    patterns = patterns_for_language("java")
    line = "SecureRandom rnd = new SecureRandom();"
    util_random = next(p for p in patterns if p.id == "java-util-random")
    # "new Random(" should not match "new SecureRandom(" due to word boundary handling
    assert re.search(util_random.regex, line) is None


def test_go_math_rand_matches():
    patterns = patterns_for_language("go")
    line = "token := rand.Intn(1000000)"
    assert any(re.search(p.regex, line) for p in patterns)


def test_php_mt_rand_matches():
    patterns = patterns_for_language("php")
    line = "$otp = mt_rand(100000, 999999);"
    assert any(re.search(p.regex, line) for p in patterns)


def test_c_srand_time_matches():
    patterns = patterns_for_language("c")
    line = "srand(time(NULL));"
    assert any(p.id == "c-srand-time" and re.search(p.regex, line) for p in patterns)


def test_language_extension_map_covers_common_extensions():
    for ext in (".py", ".js", ".ts", ".java", ".go", ".php", ".rb", ".c", ".cpp", ".cs"):
        assert ext in LANGUAGE_BY_EXTENSION
