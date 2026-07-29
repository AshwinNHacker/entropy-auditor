import re

from entropy_auditor.secret_patterns import SECRET_PATTERNS, pattern_by_id


def test_all_patterns_compile():
    for p in SECRET_PATTERNS:
        re.compile(p.regex)


def test_pattern_ids_are_unique():
    ids = [p.id for p in SECRET_PATTERNS]
    assert len(ids) == len(set(ids))


def test_aws_access_key_detected():
    pattern = pattern_by_id("aws-access-key-id")
    line = 'aws_key = "AKIAIOSFODNN7EXAMPLE"'
    assert re.search(pattern.regex, line)


def test_github_pat_detected():
    pattern = pattern_by_id("github-pat")
    line = 'GITHUB_TOKEN = "ghp_1234567890abcdefghij1234567890abcdEF"'
    assert re.search(pattern.regex, line)


def test_private_key_block_detected():
    pattern = pattern_by_id("private-key-block")
    line = "-----BEGIN RSA PRIVATE KEY-----"
    assert re.search(pattern.regex, line)


def test_connection_string_with_creds_detected():
    pattern = pattern_by_id("generic-connection-string")
    line = 'DATABASE_URL = "postgres://admin:S3cr3tP4ss@db.internal:5432/prod"'
    assert re.search(pattern.regex, line)


def test_normal_url_without_creds_not_flagged_by_connection_string_rule():
    pattern = pattern_by_id("generic-connection-string")
    line = 'DOCS_URL = "https://example.com/docs"'
    assert re.search(pattern.regex, line) is None


def test_stripe_live_key_detected():
    pattern = pattern_by_id("stripe-live-key")
    line = 'stripe.api_key = "sk_live_4eC39HqLyjWDarjtT1zdp7dc"'
    assert re.search(pattern.regex, line)
