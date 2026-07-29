from entropy_auditor.entropy import (
    Charset,
    analyze_candidate,
    analyze_line,
    classify_charset,
    shannon_entropy,
)


def test_shannon_entropy_empty_string():
    assert shannon_entropy("") == 0.0


def test_shannon_entropy_single_char_repeated_is_zero():
    assert shannon_entropy("aaaaaaaaaa") == 0.0


def test_shannon_entropy_high_for_random_hex():
    # genuinely random-looking 32-char hex string
    assert shannon_entropy("9f86d081884c7d659a2feaa0c55ad015") > 3.0


def test_classify_charset_hex():
    assert classify_charset("deadbeefcafebabe0011") == Charset.HEX


def test_classify_charset_base64():
    assert classify_charset("YWJjZGVmZ2hpams3NDU2Nzg5") is not None


def test_classify_charset_plain_word_falls_back_base62_or_none():
    result = classify_charset("helloworld")
    assert result in (Charset.BASE62, None)


def test_analyze_candidate_rejects_short_strings():
    assert analyze_candidate("abc123") is None


def test_analyze_candidate_rejects_low_entropy_repeats():
    assert analyze_candidate("aaaaaaaaaaaaaaaaaaaa") is None


def test_analyze_candidate_flags_high_entropy_hex():
    # A realistic 40-char hex secret (like a sha1 hmac key)
    candidate = "8f14e45fceea167a5a36dedd4bea2543f56b7a1"
    result = analyze_candidate(candidate)
    assert result is not None
    assert result.charset == Charset.HEX
    assert result.exceeds_threshold


def test_analyze_candidate_ignores_urls():
    assert analyze_candidate("https://example.com/some/long/path/here") is None


def test_analyze_line_extracts_multiple_literals():
    line = (
        'token = "wkBhCKLZhK77EdSBj/f+Q7EdnN1n3TESn8QpLm2Zk9Rc"  '
        "# genuinely random base64, high entropy"
    )
    findings = analyze_line(line)
    assert len(findings) >= 1


def test_analyze_line_no_findings_for_plain_sentence():
    line = 'message = "hello world this is just a plain sentence"'
    assert analyze_line(line) == []
