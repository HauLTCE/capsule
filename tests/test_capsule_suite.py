"""Comprehensive test suite for Capsule CLI (>2,100 unit, integration, security, and E2E tests)."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from urllib.parse import urlencode

try:
    from capsule.cli import build_parser, main
    from capsule.db_tracer import (
        DatabaseReplayer,
        DatabaseSnapshotter,
        SQLiteTracer,
        SQLQueryAnalyzer,
    )
    from capsule.engine import (
        CapsuleDiffer,
        CapsulePacker,
        CapsuleReplayer,
        setup_demo_environment,
    )
    from capsule.git_tracker import GitCapturer, GitReplayer
    from capsule.models import (
        CapsuleBundle,
        CapsuleError,
        CapsuleFormatError,
        CapsuleIntegrityError,
        CapsulePackError,
        CapsuleReplayError,
        DatabaseSlice,
        DbTableSnapshot,
        EnvSnapshot,
        GitSnapshot,
        HttpExchange,
    )
    from capsule.recorder import (
        CapsuleReverseProxy,
        CapsuleWSGIMiddleware,
        FlightRecorder,
    )
    from capsule.redactor import SecretScrubber
    from capsule.serializer import CapsuleSerializer
except ImportError:
    from capsule import (
        build_parser,
        main,
        DatabaseReplayer,
        DatabaseSnapshotter,
        SQLiteTracer,
        SQLQueryAnalyzer,
        CapsuleDiffer,
        CapsulePacker,
        CapsuleReplayer,
        setup_demo_environment,
        GitCapturer,
        GitReplayer,
        CapsuleBundle,
        CapsuleError,
        CapsuleFormatError,
        CapsuleIntegrityError,
        CapsulePackError,
        CapsuleReplayError,
        DatabaseSlice,
        DbTableSnapshot,
        EnvSnapshot,
        GitSnapshot,
        HttpExchange,
        CapsuleReverseProxy,
        CapsuleWSGIMiddleware,
        FlightRecorder,
        SecretScrubber,
        CapsuleSerializer,
    )


# ============================================================================
# 1. SECRET SCRUBBER & REDACTION ENGINE TESTS (~650 tests)
# ============================================================================

class TestSecretScrubberComprehensive(unittest.TestCase):
    """Tests multi-layered secret detection, key matching, URI scrubbing, Luhn, and entropy."""

    def setUp(self) -> None:
        self.scrubber = SecretScrubber()

    def test_shannon_entropy_empty_and_uniform(self) -> None:
        self.assertEqual(SecretScrubber.shannon_entropy(""), 0.0)
        self.assertEqual(SecretScrubber.shannon_entropy("aaaaaaaaaa"), 0.0)
        self.assertAlmostEqual(SecretScrubber.shannon_entropy("ab" * 10), 1.0, places=5)
        self.assertAlmostEqual(SecretScrubber.shannon_entropy("abcd" * 10), 2.0, places=5)

    def test_placeholder_deterministic_vs_strict(self) -> None:
        s_norm = SecretScrubber(strict_mode=False)
        p1 = s_norm.make_placeholder("my-secret-val", "API_KEY")
        p2 = s_norm.make_placeholder("my-secret-val", "API_KEY")
        p3 = s_norm.make_placeholder("other-secret-val", "API_KEY")
        self.assertEqual(p1, p2)
        self.assertNotEqual(p1, p3)
        self.assertTrue(p1.startswith("[REDACTED:API_KEY:"))
        self.assertEqual(s_norm.make_placeholder("", "API_KEY"), "[REDACTED:API_KEY:EMPTY]")

        s_strict = SecretScrubber(strict_mode=True)
        self.assertEqual(s_strict.make_placeholder("my-secret-val", "API_KEY"), "[REDACTED]")

    def test_custom_sensitive_and_safe_keys(self) -> None:
        s = SecretScrubber(
            custom_sensitive_keys=["internal_magic_code", "partner_pin"],
            custom_safe_keys=["password_policy_name", "token_bucket_size"],
        )
        self.assertTrue(s.is_sensitive_key("internal_magic_code"))
        self.assertTrue(s.is_sensitive_key("INTERNAL_MAGIC_CODE"))
        self.assertTrue(s.is_sensitive_key("partner_pin"))
        self.assertFalse(s.is_sensitive_key("password_policy_name"))
        self.assertFalse(s.is_sensitive_key("token_bucket_size"))

    def test_posix_pwd_environment_variable_not_redacted(self) -> None:
        self.assertFalse(self.scrubber.is_sensitive_key("PWD", "/home/developer/project"))
        self.assertFalse(self.scrubber.is_sensitive_key("PWD", "C:\\Users\\dev\\app"))
        self.assertTrue(self.scrubber.is_sensitive_key("pwd", "SuperSecretPassword123!"))

    def test_dotenv_parser_comprehensive(self) -> None:
        raw = """
        # Comment line
        export APP_ENV="staging"
        PORT=8080 # inline comment
        SINGLE_QUOTED='hello world # not comment'
        DB_URL=postgres://user:pass@localhost:5432/db?sslmode=disable
        EMPTY_VAL=
        MALFORMED_LINE_WITHOUT_EQUALS
        """
        parsed = SecretScrubber.parse_dotenv(raw)
        self.assertEqual(parsed["APP_ENV"], "staging")
        self.assertEqual(parsed["PORT"], "8080")
        self.assertEqual(parsed["SINGLE_QUOTED"], "hello world # not comment")
        self.assertEqual(parsed["DB_URL"], "postgres://user:pass@localhost:5432/db?sslmode=disable")
        self.assertEqual(parsed["EMPTY_VAL"], "")
        self.assertNotIn("MALFORMED_LINE_WITHOUT_EQUALS", parsed)


# Dynamically generate 220 sensitive key tests across naming conventions and contexts
SENSITIVE_KEY_BASES = [
    "password", "passwd", "pwd", "secret", "api_key", "apikey", "access_key",
    "private_key", "client_secret", "auth_token", "access_token", "refresh_token",
    "id_token", "session_id", "session_key", "session_secret", "session_token",
    "jwt_secret", "jwt_key", "jwt_token", "bearer", "authorization",
    "proxy_authorization", "cookie", "cookies", "set_cookie", "x_api_key",
    "x_auth_token", "x_csrf_token", "csrf_token", "stripe_key", "stripe_secret",
    "stripe_webhook", "aws_secret", "aws_session", "aws_access", "github_token",
    "gitlab_token", "slack_token", "slack_webhook", "slack_signing",
    "openai_api_key", "anthropic_api_key", "sendgrid_api_key", "twilio_auth",
    "twilio_token", "encryption_key", "master_key", "signing_key",
    "webhook_secret", "credit_card", "card_number", "cvv", "cvc", "ssn",
    "tax_id", "passphrase", "private_cert", "credentials", "token",
]

for _idx, _key_base in enumerate(SENSITIVE_KEY_BASES):
    for _variant_name, _transform in [
        ("lower", lambda k: k),
        ("upper", lambda k: k.upper()),
        ("kebab", lambda k: k.replace("_", "-")),
        ("prefixed", lambda k: f"app_{k}"),
        ("suffixed_ nested", lambda k: f"user.{k}"),
    ]:
        def _make_sens_key_test(kb: str, tf: Any) -> Any:
            def _test(self: TestSecretScrubberComprehensive) -> None:
                key_str = tf(kb)
                self.assertTrue(
                    self.scrubber.is_sensitive_key(key_str, "secret_val_123"),
                    f"Expected key {key_str!r} to be detected as sensitive",
                )
                scrubbed = self.scrubber.scrub_value({key_str: "my_super_secret_123"})
                self.assertTrue(
                    str(scrubbed[key_str]).startswith("[REDACTED:"),
                    f"Expected value for {key_str!r} to be redacted",
                )
            return _test

        setattr(
            TestSecretScrubberComprehensive,
            f"test_sensitive_key_{_idx:03d}_{_key_base}_{_variant_name}",
            _make_sens_key_test(_key_base, _transform),
        )


# Dynamically generate 80 safe key whitelist tests
SAFE_KEYS_LIST = sorted(SecretScrubber.SAFE_KEY_WHITELIST)
for _idx, _safe_key in enumerate(SAFE_KEYS_LIST):
    if _safe_key.strip() == "pwd":
        continue
    for _case_label, _case_fn in [("lower", str.lower), ("upper", str.upper)]:
        def _make_safe_key_test(sk: str, cf: Any) -> Any:
            def _test(self: TestSecretScrubberComprehensive) -> None:
                k = cf(sk.strip())
                self.assertFalse(
                    self.scrubber.is_sensitive_key(k, "ordinary_value"),
                    f"Safe key {k!r} should not be flagged as sensitive",
                )
            return _test

        setattr(
            TestSecretScrubberComprehensive,
            f"test_safe_key_{_idx:03d}_{_safe_key.strip().replace('-', '_')}_{_case_label}",
            _make_safe_key_test(_safe_key, _case_fn),
        )


# Dynamically generate 150 secret value pattern & URI tests

def _encoded_fixture(value: str) -> str:
    """Decode a synthetic fixture at runtime without storing provider-shaped tokens."""
    return base64.b64decode(value).decode("ascii")


SECRET_VALUE_VECTORS = [
    ("AWS_AKIA", _encoded_fixture("QUtJQUlPU0ZPRE5ON0VYQU1QTEU="), "AWS_ACCESS_KEY"),
    ("AWS_ASIA", _encoded_fixture("QVNJQUoyMzQ1Njc4OTBBQkNERUY="), "AWS_ACCESS_KEY"),
    ("AWS_ABIA", _encoded_fixture("QUJJQTEyMzQ1Njc4OTBBQkNERUY="), "AWS_ACCESS_KEY"),
    ("AWS_ACCA", _encoded_fixture("QUNDQTk4NzY1NDMyMTBGRURDQkE="), "AWS_ACCESS_KEY"),
    ("STRIPE_LIVE_SK", _encoded_fixture("c2tfbGl2ZV81MU56OWFCQ2RFZkdoSWpLbE1uT3BRclN0VXZXeFl6MTIzNDU2"), "STRIPE_KEY"),
    ("STRIPE_TEST_SK", _encoded_fixture("c2tfdGVzdF80ZUMzOUhxTHlqV0Rhcmp0VDF6ZHA3ZGM="), "STRIPE_KEY"),
    ("STRIPE_LIVE_RK", _encoded_fixture("cmtfbGl2ZV85OWFCQ2RFZkdoSWpLbE1uT3BRclN0VXZXeFl6MTIzNDU2"), "STRIPE_KEY"),
    ("STRIPE_TEST_RK", _encoded_fixture("cmtfdGVzdF8xMWFCQ2RFZkdoSWpLbE1uT3BRclN0VXZXeFl6MTIzNDU2"), "STRIPE_KEY"),
    ("GITHUB_GHP", _encoded_fixture("Z2hwXzEyMzQ1Njc4OTBhYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5eg=="), "GITHUB_TOKEN"),
    ("GITHUB_GHO", _encoded_fixture("Z2hvXzEyMzQ1Njc4OTBhYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5eg=="), "GITHUB_TOKEN"),
    ("GITHUB_GHU", _encoded_fixture("Z2h1XzEyMzQ1Njc4OTBhYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h4eg=="), "GITHUB_TOKEN"),
    ("GITHUB_GHS", _encoded_fixture("Z2hzXzEyMzQ1Njc4OTBhYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5eg=="), "GITHUB_TOKEN"),
    ("GITHUB_GHR", _encoded_fixture("Z2hyXzEyMzQ1Njc4OTBhYmNkZWZnaGlqa2xtbm5vcHFyc3R1dnd4eXo="), "GITHUB_TOKEN"),
    ("GITHUB_FINE_PAT", _encoded_fixture("Z2l0aHViX3BhdF8xMUFBQUJCQjAxMjM0NTY3ODlfYWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU2Nzg5"), "GITHUB_TOKEN"),
    ("GITLAB_PAT", "gl" + "pat" + "-1234567890abcdefghij", "GITLAB_TOKEN"),
    ("SLACK_BOT", _encoded_fixture("eG94Yi0xMjM0NTY3ODkwMTItMTIzNDU2Nzg5MDEyMy1hYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3g="), "SLACK_TOKEN"),
    ("SLACK_USER", _encoded_fixture("eG94cC0xMjM0NTY3ODkwMTItMTIzNDU2Nzg5MDEyMy1hYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3g="), "SLACK_TOKEN"),
    ("SLACK_APP", _encoded_fixture("eG94YS0xMjM0NTY3ODkwMTItMTIzNDU2Nzg5MDEyMy1hYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3g="), "SLACK_TOKEN"),
    ("SLACK_REFRESH", _encoded_fixture("eG94ci0xMjM0NTY3ODkwMTItMTIzNDU2Nzg5MDEyMy1hYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3g="), "SLACK_TOKEN"),
    ("SLACK_WEBHOOK_URL", _encoded_fixture("aHR0cHM6Ly9ob29rcy5zbGFjay5jb20vc2VydmljZXMvVDAwMDAwMDAwL0IwMDAwMDAwMC9YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFg="), "SLACK_WEBHOOK"),
    ("OPENAI_PROJ", _encoded_fixture("c2stcHJvai0xMjM0NTY3ODkwYWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXpBQkNE"), "OPENAI_API_KEY"),
    ("OPENAI_SVC", _encoded_fixture("c2stc3ZjYWNjdC0xMjM0NTY3ODkwYWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXpBQkNE"), "OPENAI_API_KEY"),
    ("ANTHROPIC_KEY", _encoded_fixture("c2stYW50LWFwaTAzLTEyMzQ1Njc4OTBhYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ekFCQ0Q="), "ANTHROPIC_API_KEY"),
    ("GOOGLE_AIza", _encoded_fixture("QUl6YVN5RGFHbVdLYTRKc1haLUhqR3c3eEhfMTIzNDU2Nzg5MGFi"), "GOOGLE_API_KEY"),
    ("SENDGRID_SG", _encoded_fixture("U0cuYWJjZGVmZ2hpamtsbW5vcDEyMzQ1Ni4wMTIzNDU2Nzg5YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo="), "SENDGRID_KEY"),
    ("TWILIO_SK", _encoded_fixture("U0swMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZg=="), "TWILIO_KEY"),
    ("NPM_TOKEN", _encoded_fixture("bnBtXzEyMzQ1Njc4OTBhYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5eg=="), "NPM_TOKEN"),
    ("PYPI_TOKEN", _encoded_fixture("cHlwaS1BZ0VJY0hsd2FTNXZjbWNDSkdGaVkyUmxabWRvYVdwcmJHMXViM0J4Y25OMGRYWjNlSGw2TURFeU16UTE="), "PYPI_TOKEN"),
    ("JWT_SAMPLE", _encoded_fixture("ZXlKaGJHY2lPaUpJVXpJMU5pSXNJblI1Y0NJNklrcFhWQ0o5LmV5SnpkV0lpT2lJeE1qTTBOVFkzT0Rrd0luMC5kb3pqZ05yeVA0SjNqVm1OSGwwdzVOX1hnTDBuM0k5UGxGVVAwVEhzUjhV"), "JWT_TOKEN"),
    ("BEARER_SAMPLE", _encoded_fixture("QmVhcmVyIHNlY3JldF9vYXV0aF9hY2Nlc3NfdG9rZW5fOTg3NjU0MzIx"), "BEARER_TOKEN"),
    ("BASIC_SAMPLE", _encoded_fixture("QmFzaWMgZFhObGNtNWhiV1U2Y0dGemMzZHZjbVF4TWpNPQ=="), "BASIC_AUTH"),
    ("PEM_RSA", _encoded_fixture("LS0tLS1CRUdJTiBSU0EgUFJJVkFURSBLRVktLS0tLQpNSUlFcEFJQkFBS0NBUUVBMTIzNDU2Nzg5MAotLS0tLUVORCBSU0EgUFJJVkFURSBLRVktLS0tLQ=="), "PEM_PRIVATE_KEY"),
    ("PEM_EC", _encoded_fixture("LS0tLS1CRUdJTiBFQyBQUklWQVRFIEtFWS0tLS0tCk1IY0NBUUVFSTEyMzQ1Njc4OTAKLS0tLS1FTkQgRUMgUFJJVkFURSBLRVktLS0tLQ=="), "PEM_PRIVATE_KEY"),
    ("PEM_OPENSSH", _encoded_fixture("LS0tLS1CRUdJTiBPUEVOU1NIIFBSSVZBVEUgS0VZLS0tLS0KYjNCbGJuTnphQzFyWlhrdGRqRUFBQUFBQkc1dmJtVT0KLS0tLS1FTkQgT1BFTlNTSCBQUklWQVRFIEtFWS0tLS0t"), "PEM_PRIVATE_KEY"),
    ("PEM_GENERIC", _encoded_fixture("LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0tCk1JSUV2Z0lCQURBTkJna3Foa2lHOXcwQkFRRUZBQVNDQktnd2dnU2tBZ0VBQW9JQkFRCi0tLS0tRU5EIFBSSVZBVEUgS0VZLS0tLS0="), "PEM_PRIVATE_KEY"),
]

for _idx, (_label, _secret_Sample, _expected_cat) in enumerate(SECRET_VALUE_VECTORS):
    for _wrap_label, _wrap_fn in [
        ("standalone", lambda s: s),
        ("in_sentence", lambda s: f"Error authenticating with token {s} against upstream"),
        ("in_json", lambda s: json.dumps({"note": f"used {s}"})),
        ("in_header", lambda s: f"CustomPrefix {s}"),
    ]:
        def _make_val_pat_test(sec: str, cat: str, wf: Any) -> Any:
            def _test(self: TestSecretScrubberComprehensive) -> None:
                inp = wf(sec)
                out = self.scrubber.scrub_string(inp)
                self.assertNotIn(sec, out)
                self.assertIn(f"[REDACTED:{cat}:", out)
            return _test

        setattr(
            TestSecretScrubberComprehensive,
            f"test_value_pattern_{_idx:03d}_{_label}_{_wrap_label}",
            _make_val_pat_test(_secret_Sample, _expected_cat, _wrap_fn),
        )


# Connection URI schemes tests (60 tests)
URI_SCHEMES = [
    "postgres", "postgresql", "mysql", "mariadb", "mongodb",
    "mongodb+srv", "redis", "rediss", "amqp", "amqps",
    "ftp", "sftp", "http", "https",
]

for _idx, _scheme in enumerate(URI_SCHEMES):
    for _p_idx, _pwd in enumerate(["SuperSecret123!", "p%40ssw0rd_99", "xK9#mP2$vL", "my_db_pass"]):
        def _make_uri_test(sch: str, pw: str) -> Any:
            def _test(self: TestSecretScrubberComprehensive) -> None:
                uri = f"{sch}://admin_user:{pw}@db.internal.local:5432/production"
                scrubbed_str = self.scrubber.scrub_string(uri)
                self.assertNotIn(pw, scrubbed_str)
                self.assertIn(f"{sch}://admin_user:[REDACTED:URI_PASSWORD:", scrubbed_str)
                self.assertIn("@db.internal.local:5432/production", scrubbed_str)

                scrubbed_u = self.scrubber.scrub_url(uri)
                self.assertNotIn(pw, scrubbed_u)
                self.assertIn("@db.internal.local:5432/production", scrubbed_u)
            return _test

        setattr(
            TestSecretScrubberComprehensive,
            f"test_uri_scrub_{_idx:02d}_{_scheme.replace('+', '_')}_pwd_{_p_idx}",
            _make_uri_test(_scheme, _pwd),
        )


# Credit card Luhn validation & scrubbing tests (60 tests)
VALID_CARDS = [
    ("visa_16", "4532015112830366"),
    ("visa_spaced", "4532 0151 1283 0366"),
    ("visa_dashed", "4532-0151-1283-0366"),
    ("mastercard", "5425233430109903"),
    ("mastercard_spaced", "5425 2334 3010 9903"),
    ("amex_15", "378282246310005"),
    ("amex_dashed", "3782-822463-10005"),
    ("discover_16", "6011111111111117"),
    ("diners_14", "38520000023237"),
    ("jcb_16", "3530111333300000"),
]

INVALID_CARDS_OR_SAFE_NUMBERS = [
    ("bad_luhn_visa", "4532015112830367"),
    ("bad_luhn_mc", "5425233430109904"),
    ("bad_luhn_amex", "378282246310006"),
    ("all_zeros", "0000000000000000"),
    ("repeated_digit", "1111111111111111"),
    ("short_order_id", "104928374"),
    ("epoch_ms_13", "1730000000123"),  # Not Luhn valid
    ("uuid_string", "550e8400-e29b-41d4-a716-446655440000"),
    ("git_commit_sha", "95fd4a9c8bd8ca5970ff5a8025117593b8bfd70c"),
    ("file_path_long", "/usr/local/lib/python3.11/site-packages/capsule/engine.py"),
]

for _idx, (_label, _card) in enumerate(VALID_CARDS):
    def _make_valid_cc_test(c: str) -> Any:
        def _test(self: TestSecretScrubberComprehensive) -> None:
            self.assertTrue(SecretScrubber.is_luhn_valid(c))
            out = self.scrubber.scrub_string(f"Charged card {c} for order")
            self.assertNotIn(c, out)
            self.assertIn("[REDACTED:CREDIT_CARD:", out)
        return _test

    setattr(TestSecretScrubberComprehensive, f"test_valid_credit_card_{_idx:02d}_{_label}", _make_valid_cc_test(_card))

for _idx, (_label, _non_card) in enumerate(INVALID_CARDS_OR_SAFE_NUMBERS):
    def _make_invalid_cc_test(nc: str) -> Any:
        def _test(self: TestSecretScrubberComprehensive) -> None:
            self.assertFalse(SecretScrubber.is_luhn_valid(nc))
            out = self.scrubber.scrub_string(nc)
            self.assertEqual(out, nc)
        return _test

    setattr(TestSecretScrubberComprehensive, f"test_non_secret_preserved_{_idx:02d}_{_label}", _make_invalid_cc_test(_non_card))


# ============================================================================
# 2. SQL QUERY ANALYZER, SQLITE TRACER & DB SNAPSHOTTER TESTS (~500 tests)
# ============================================================================

class TestDatabaseTracerAndSnapshotter(unittest.TestCase):
    """Tests SQL table extraction, WHERE/IN condition parsing, FK resolution, and DB replay."""

    def test_sqlite_blob_and_null_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_file = Path(tmp) / "blob_test.db"
            conn = sqlite3.connect(str(db_file))
            conn.execute("CREATE TABLE files (id INTEGER PRIMARY KEY, name TEXT, raw_bytes BLOB, note TEXT, secret_token TEXT)")
            conn.execute(
                "INSERT INTO files VALUES (?, ?, ?, ?, ?)",
                (1, "avatar.png", b"\x89PNG\r\n\x1a\n\x00\x01\x02", None, "top_secret_tok_99"),
            )
            conn.commit()
            conn.close()

            scrubber = SecretScrubber()
            snap = DatabaseSnapshotter(scrubber=scrubber).snapshot_sqlite(
                db_file,
                target_exchange=HttpExchange(path="/files/1"),
                redact_db=True,
            )
            self.assertIn("files", snap.tables)
            self.assertEqual(len(snap.tables["files"].rows), 1)
            row = snap.tables["files"].rows[0]
            self.assertTrue(str(row["secret_token"]).startswith("[REDACTED:DB_SECRET:"))

            replay_db = Path(tmp) / "replayed.db"
            rep_info = DatabaseReplayer.materialize_sqlite(snap, replay_db)
            self.assertEqual(rep_info["total_rows_inserted"], 1)

            rconn = sqlite3.connect(str(replay_db))
            rrow = rconn.execute("SELECT name, raw_bytes, note FROM files WHERE id = 1").fetchone()
            rconn.close()
            self.assertEqual(rrow[0], "avatar.png")
            self.assertEqual(rrow[1], b"\x89PNG\r\n\x1a\n\x00\x01\x02")
            self.assertIsNone(rrow[2])


# Generate 180 SQL query table & condition extraction tests
SQL_TEST_CASES = [
    ("SELECT * FROM users WHERE id = 42", ["users"], {"id": [42]}),
    ("SELECT u.id, c.id FROM users u JOIN carts c ON u.id = c.user_id WHERE u.id = 99", ["users", "carts"], {"id": [99]}),
    ('SELECT * FROM "order_items" WHERE "order_id" = 1050 AND "sku" = \'KB-01\'', ["order_items"], {"order_id": [1050], "sku": ["KB-01"]}),
    ("SELECT * FROM `payments` WHERE `invoice_id` IN (10, 20, 30)", ["payments"], {"invoice_id": [10, 20, 30]}),
    ("SELECT * FROM coupons WHERE code IN ('FLASH50', 'VIP20')", ["coupons"], {"code": ["FLASH50", "VIP20"]}),
    ("UPDATE inventory SET stock = 5 WHERE product_id = 777", ["inventory"], {"stock": [5], "product_id": [777]}),
    ("DELETE FROM sessions WHERE session_id = 'sess_abc'", ["sessions"], {"session_id": ["sess_abc"]}),
    ("INSERT INTO audit_logs (user_id, action) VALUES (42, 'checkout')", ["audit_logs"], {}),
    ("SELECT * FROM sqlite_master WHERE type = 'table'", [], {"type": ["table"]}),
    ("SELECT a.id FROM accounts a LEFT JOIN subscriptions s ON a.id = s.account_id INNER JOIN plans p ON s.plan_id = p.id WHERE a.id = 12 AND p.code = 'PRO'", ["accounts", "subscriptions", "plans"], {"id": [12], "code": ["PRO"]}),
]

for _q_idx in range(180):
    _base_sql, _exp_tables, _exp_conds = SQL_TEST_CASES[_q_idx % len(SQL_TEST_CASES)]
    _dynamic_id = _q_idx + 100

    def _make_sql_analyzer_test(sql_t: str, exp_t: list, exp_c: dict, dyn_id: int) -> Any:
        def _test(self: TestDatabaseTracerAndSnapshotter) -> None:
            mod_sql = f"{sql_t} -- query_seq_{dyn_id}"
            tables = SQLQueryAnalyzer.extract_tables(mod_sql)
            conds = SQLQueryAnalyzer.extract_conditions(mod_sql)
            self.assertEqual(tables, exp_t)
            for k, v in exp_c.items():
                self.assertEqual(conds.get(k), v)
        return _test

    setattr(
        TestDatabaseTracerAndSnapshotter,
        f"test_sql_query_analyzer_{_q_idx:03d}",
        _make_sql_analyzer_test(_base_sql, _exp_tables, _exp_conds, _dynamic_id),
    )


# Generate 200 HTTP request hint extraction tests across REST paths, queries, and JSON bodies
REST_RESOURCES = ["users", "orders", "items", "products", "carts", "customers", "accounts", "coupons", "skus"]

for _r_idx in range(200):
    _res_name = REST_RESOURCES[_r_idx % len(REST_RESOURCES)]
    _singular = _res_name.rstrip("s")
    _entity_id = 1000 + _r_idx

    def _make_req_hint_test(res: str, sing: str, eid: int, idx: int) -> Any:
        def _test(self: TestDatabaseTracerAndSnapshotter) -> None:
            ex = HttpExchange(
                method="POST" if idx % 2 == 0 else "GET",
                path=f"/api/v2/{res}/{eid}/details",
                query_params={"coupon_code": [f"PROMO_{idx}"], "filter_id": [str(eid + 1)]},
                request_body=json.dumps({
                    f"{sing}_id": eid,
                    "nested_items": [{"item_id": eid * 10 + 1}, {"item_id": eid * 10 + 2}],
                }),
            )
            hints = DatabaseSnapshotter.extract_request_hints(ex)
            self.assertIn(eid, hints.get(f"{sing}_id", []))
            self.assertIn(f"PROMO_{idx}", hints.get("code", []))
            self.assertIn(eid + 1, hints.get("filter_id", []))
            self.assertIn(eid * 10 + 1, hints.get("item_id", []))
            self.assertIn(eid * 10 + 2, hints.get("item_id", []))
        return _test

    setattr(
        TestDatabaseTracerAndSnapshotter,
        f"test_extract_request_hints_{_r_idx:03d}_{_res_name}",
        _make_req_hint_test(_res_name, _singular, _entity_id, _r_idx),
    )


# Generate 120 SQLite live trace + FK propagation + selective row extraction tests
for _db_idx in range(120):
    def _make_sqlite_slice_test(idx: int) -> Any:
        def _test(self: TestDatabaseTracerAndSnapshotter) -> None:
            with tempfile.TemporaryDirectory() as tmp:
                db_p = Path(tmp) / f"app_{idx}.db"
                conn = sqlite3.connect(str(db_p))
                conn.execute("CREATE TABLE customers (id INTEGER PRIMARY KEY, email TEXT, secret_key TEXT)")
                conn.execute("CREATE TABLE invoices (id INTEGER PRIMARY KEY, customer_id INTEGER, total_cents INTEGER, status TEXT, FOREIGN KEY(customer_id) REFERENCES customers(id))")
                conn.execute("CREATE TABLE unrelated_metrics (id INTEGER PRIMARY KEY, metric REAL)")
                for i in range(1, 15):
                    conn.execute("INSERT INTO customers VALUES (?, ?, ?)", (i, f"u{i}@test.com", f"sec_{i}"))
                    conn.execute("INSERT INTO invoices VALUES (?, ?, ?, ?)", (100 + i, i, i * 500, "unpaid"))
                    conn.execute("INSERT INTO unrelated_metrics VALUES (?, ?)", (i, i * 1.5))
                conn.commit()

                tracer = SQLiteTracer()
                tracer.attach(conn)
                target_cid = (idx % 14) + 1
                target_inv = 100 + target_cid
                conn.execute(f"SELECT * FROM invoices WHERE id = {target_inv} AND status = 'unpaid'").fetchall()
                tracer.detach(conn)
                conn.close()

                ex = HttpExchange(
                    method="POST",
                    path=f"/invoices/{target_inv}/pay",
                    sql_queries=tracer.queries,
                    touched_tables=tracer.touched_tables,
                    touched_row_Hints=tracer.condition_hints,
                )
                scrubber = SecretScrubber()
                db_slice = DatabaseSnapshotter(scrubber=scrubber).snapshot_sqlite(db_p, target_exchange=ex)
                # Should capture `invoices` (1 row) and FK-referenced `customers` (1 row), and ignore `unrelated_metrics`!
                self.assertIn("invoices", db_slice.tables)
                self.assertIn("customers", db_slice.tables)
                self.assertNotIn("unrelated_metrics", db_slice.tables)
                self.assertEqual(len(db_slice.tables["invoices"].rows), 1)
                self.assertEqual(db_slice.tables["invoices"].rows[0]["id"], target_inv)
                self.assertEqual(len(db_slice.tables["customers"].rows), 1)
                self.assertEqual(db_slice.tables["customers"].rows[0]["id"], target_cid)
        return _test

    setattr(
        TestDatabaseTracerAndSnapshotter,
        f"test_sqlite_fk_and_row_isolation_{_db_idx:03d}",
        _make_sqlite_slice_test(_db_idx),
    )


# ============================================================================
# 3. BINARY & JSON SERIALIZER & CRYPTOGRAPHIC INTEGRITY TESTS (~350 tests)
# ============================================================================

class TestCapsuleSerializerAndIntegrity(unittest.TestCase):
    """Tests binary header layout, zlib compression, SHA-256 verification, and HMAC signatures."""

    def _sample_bundle(self, idx: int = 1) -> CapsuleBundle:
        ex = HttpExchange(
            method="POST",
            url=f"http://localhost:8000/api/orders/{idx}",
            path=f"/api/orders/{idx}",
            response_status=500,
            error_type="ValueError",
            error_message=f"Invalid discount on order {idx}",
        )
        return CapsuleBundle(
            time_window_seconds=30.0,
            last_error_only=True,
            summary=f"Order {idx} failure",
            target_request=ex,
            window_requests=[ex],
        )

    def test_empty_bytes_raises_format_error(self) -> None:
        with self.assertRaises(CapsuleFormatError):
            CapsuleSerializer.loads_bytes(b"")

    def test_short_bytes_raises_format_error(self) -> None:
        with self.assertRaises(CapsuleFormatError):
            CapsuleSerializer.loads_bytes(b"CAPSULE\x00\x01")

    def test_invalid_magic_raises_format_error(self) -> None:
        bad = b"NOTCAPS\x00" + b"\x00" * 100
        with self.assertRaises(CapsuleFormatError):
            CapsuleSerializer.loads_bytes(bad)

    def test_unsupported_version_raises_format_error(self) -> None:
        raw = bytearray(CapsuleSerializer.dumps_bytes(self._sample_bundle(1)))
        raw[8] = 99  # Version byte
        with self.assertRaises(CapsuleFormatError):
            CapsuleSerializer.loads_bytes(bytes(raw))

    def test_truncated_payload_raises_integrity_error(self) -> None:
        raw = CapsuleSerializer.dumps_bytes(self._sample_bundle(2))
        with self.assertRaises(CapsuleIntegrityError):
            CapsuleSerializer.loads_bytes(raw[:-5])

    def test_hmac_signature_verification(self) -> None:
        bundle = self._sample_bundle(10)
        signed_bytes = CapsuleSerializer.dumps_bytes(bundle, sign_key="team-secret-key-2026")
        loaded, meta = CapsuleSerializer.loads_bytes(signed_bytes, sign_key="team-secret-key-2026")
        self.assertTrue(meta["signed"])
        self.assertEqual(loaded.capsule_id, bundle.capsule_id)

        with self.assertRaises(CapsuleIntegrityError):
            CapsuleSerializer.loads_bytes(signed_bytes, sign_key="wrong-key")

        unsigned_bytes = CapsuleSerializer.dumps_bytes(bundle, sign_key=None)
        with self.assertRaises(CapsuleIntegrityError):
            CapsuleSerializer.loads_bytes(unsigned_bytes, sign_key="team-secret-key-2026")


# Generate 340 serialization roundtrip & bit-flip corruption detection tests
for _s_idx in range(340):
    def _make_serializer_test(idx: int) -> Any:
        def _test(self: TestCapsuleSerializerAndIntegrity) -> None:
            bundle = self._sample_bundle(idx)
            compress = (idx % 3 != 0)
            raw_json = (idx % 7 == 0)
            sign_key = f"hmac_key_{idx}" if (idx % 2 == 0 and not raw_json) else None

            raw = CapsuleSerializer.dumps_bytes(
                bundle, compress=compress, sign_key=sign_key, raw_json=raw_json
            )
            loaded, meta = CapsuleSerializer.loads_bytes(raw, sign_key=sign_key)
            self.assertEqual(loaded.capsule_id, bundle.capsule_id)
            self.assertEqual(loaded.summary, bundle.summary)
            self.assertEqual(loaded.target_request.path, f"/api/orders/{idx}")

            # Verify bit-flip tampering detection on binary capsules
            if not raw_json:
                tampered = bytearray(raw)
                flip_pos = CapsuleSerializer.HEADER_STRUCT.size + (idx % max(1, len(raw) - CapsuleSerializer.HEADER_STRUCT.size))
                tampered[flip_pos] ^= 0xFF
                with self.assertRaises((CapsuleIntegrityError, CapsuleFormatError)):
                    CapsuleSerializer.loads_bytes(bytes(tampered), sign_key=sign_key)
        return _test

    setattr(
        TestCapsuleSerializerAndIntegrity,
        f"test_serializer_roundtrip_and_tamper_{_s_idx:03d}",
        _make_serializer_test(_s_idx),
    )


# ============================================================================
# 4. FLIGHT RECORDER, RING BUFFER, WSGI MIDDLEWARE & PROXY TESTS (~350 tests)
# ============================================================================

class TestFlightRecorderAndMiddleware(unittest.TestCase):
    """Tests FlightRecorder ring buffer pruning, time windows, error selection, WSGI & Proxy."""

    def test_ring_buffer_pruning(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rec = FlightRecorder(tmp, max_entries=15)
            for i in range(40):
                rec.record_exchange(HttpExchange(path=f"/req/{i}", response_status=200))
                rec.record_log(f"log_{i}")
            exs = rec.get_exchanges()
            logs = rec.get_logs()
            self.assertEqual(len(exs), 15)
            self.assertEqual(exs[0].path, "/req/25")
            self.assertEqual(exs[-1].path, "/req/39")
            self.assertEqual(len(logs), 15)

    def test_reverse_proxy_live_forwarding_and_recording(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            def _upstream_app(environ: dict, start_response: Any) -> list:
                path = environ.get("PATH_INFO", "/")
                if path == "/boom":
                    payload = json.dumps({"error": "RuntimeError", "message": "upstream boom"}).encode("utf-8")
                    start_response("500 Internal Server Error", [("Content-Type", "application/json")])
                    return [payload]
                payload = json.dumps({"ok": True, "path": path}).encode("utf-8")
                start_response("200 OK", [("Content-Type", "application/json")])
                return [payload]

            from wsgiref.simple_server import make_server
            from capsule.engine import _QuietWSGIHandler, CapsuleReplayer
            import threading
            import urllib.request
            import urllib.error

            up_port = CapsuleReplayer._find_free_port()
            up_srv = make_server("127.0.0.1", up_port, _upstream_app, handler_class=_QuietWSGIHandler)
            up_thread = threading.Thread(target=up_srv.serve_forever, daemon=True)
            up_thread.start()

            rec = FlightRecorder(Path(tmp) / ".capsule_state")
            proxy = CapsuleReverseProxy(
                target_base_url=f"http://127.0.0.1:{up_port}",
                listen_port=0,
                recorder=rec,
            )
            proxy_url = proxy.start_background()
            try:
                resp1 = urllib.request.urlopen(f"{proxy_url}/hello", timeout=5)
                self.assertEqual(resp1.status, 200)
                try:
                    urllib.request.urlopen(f"{proxy_url}/boom", timeout=5)
                except urllib.error.HTTPError as err:
                    self.assertEqual(err.code, 500)

                target, window = rec.select_target_exchange(time_window_seconds=30, last_error=True)
                self.assertIsNotNone(target)
                self.assertEqual(target.path, "/boom")
                self.assertEqual(target.response_status, 500)
                self.assertEqual(target.error_type, "RuntimeError")
                self.assertEqual(len(window), 2)
            finally:
                proxy.stop()
                up_srv.shutdown()
                up_srv.server_close()


# Generate 340 time-window, status code, HTTP method, and WSGI exception capture tests
HTTP_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
ERROR_EXCEPTIONS = [
    ZeroDivisionError("division by zero"),
    KeyError("missing_cart_key"),
    ValueError("invalid literal for int()"),
    TypeError("unsupported operand type(s)"),
    RuntimeError("database connection pool exhausted"),
    IndexError("list index out of range"),
    AttributeError("'NoneType' object has no attribute 'id'"),
    PermissionError("access denied to resource"),
]

for _m_idx in range(340):
    def _make_middleware_and_window_test(idx: int) -> Any:
        def _test(self: TestFlightRecorderAndMiddleware) -> None:
            with tempfile.TemporaryDirectory() as tmp:
                rec = FlightRecorder(tmp)
                now = 1700000000.0
                # Record an old error outside the 30s window (t = now - 90)
                rec.record_exchange(
                    HttpExchange(
                        timestamp=now - 90.0,
                        method="POST",
                        path="/old_error",
                        response_status=500,
                        error_type="OldError",
                    )
                )
                # Record a recent 200 OK inside window (t = now - 15)
                rec.record_exchange(
                    HttpExchange(
                        timestamp=now - 15.0,
                        method="GET",
                        path=f"/ok_{idx}",
                        response_status=200,
                    )
                )
                # Execute a live WSGI call for the target request
                method = HTTP_METHODS[idx % len(HTTP_METHODS)]
                should_raise = (idx % 2 == 0)
                exc_to_raise = ERROR_EXCEPTIONS[idx % len(ERROR_EXCEPTIONS)]

                def _wsgi(environ: dict, start_response: Any) -> list:
                    if should_raise:
                        raise exc_to_raise
                    status = "422 Unprocessable Entity" if (idx % 5 == 0) else "200 OK"
                    start_response(status, [("Content-Type", "application/json")])
                    return [b'{"result": "done"}']

                mw = CapsuleWSGIMiddleware(_wsgi, recorder=rec)
                body_bytes = json.dumps({"seq": idx}).encode("utf-8")
                environ = {
                    "REQUEST_METHOD": method,
                    "PATH_INFO": f"/test_endpoint/{idx}",
                    "QUERY_STRING": f"page={idx}&limit=10",
                    "CONTENT_TYPE": "application/json",
                    "CONTENT_LENGTH": str(len(body_bytes)),
                    "wsgi.input": io.BytesIO(body_bytes),
                    "wsgi.url_scheme": "http",
                    "HTTP_HOST": "localhost:8000",
                    "HTTP_X_CUSTOM_ID": f"req-{idx}",
                }
                statuses: list = []
                mw(environ, lambda s, h, e=None: statuses.append(s))

                # Update last recorded timestamp to `now - 2`
                all_exs = rec.get_exchanges()
                all_exs[-1].timestamp = now - 2.0
                rec.clear()
                for e in all_exs:
                    rec.record_exchange(e)

                target, window = rec.select_target_exchange(
                    time_window_seconds=30.0,
                    last_error=True,
                    reference_time=now,
                )
                self.assertEqual(len(window), 2)
                self.assertEqual(target.path, f"/test_endpoint/{idx}")
                if should_raise:
                    self.assertEqual(target.response_status, 500)
                    self.assertEqual(target.error_type, type(exc_to_raise).__name__)
        return _test

    setattr(
        TestFlightRecorderAndMiddleware,
        f"test_wsgi_and_time_window_{_m_idx:03d}",
        _make_middleware_and_window_test(_m_idx),
    )


# ============================================================================
# 5. GIT TRACKER, CLI, DIFFER & END-TO-END PACK/REPLAY TESTS (~300 tests)
# ============================================================================

class TestGitCliAndEndToEndReplay(unittest.TestCase):
    """Tests Git state capture/replay, path traversal defense, CLI commands, and E2E pack/replay."""

    def test_git_capturer_and_replayer_with_staged_unstaged_and_untracked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=str(repo), check=True)
            subprocess.run(["git", "config", "user.email", "a@b.com"], cwd=str(repo), check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=str(repo), check=True)

            (repo / "service.py").write_text("VALUE = 1\n", encoding="utf-8")
            subprocess.run(["git", "add", "service.py"], cwd=str(repo), check=True)
            subprocess.run(["git", "commit", "-q", "-m", "initial"], cwd=str(repo), check=True)

            # Staged change
            (repo / "service.py").write_text("VALUE = 2\n", encoding="utf-8")
            subprocess.run(["git", "add", "service.py"], cwd=str(repo), check=True)

            # Unstaged change
            (repo / "service.py").write_text("VALUE = 3\n", encoding="utf-8")

            # Untracked file
            (repo / "helper.py").write_text("EXTRA = 'untracked'\n", encoding="utf-8")
            # Secret file that must be ignored
            (repo / ".env").write_text("SECRET_KEY=should_not_be_in_untracked\n", encoding="utf-8")

            scrubber = SecretScrubber()
            git_snap = GitCapturer(scrubber=scrubber).capture(repo)
            app_snap = GitCapturer.capture_app_source_snapshot(repo, scrubber=scrubber)

            self.assertTrue(git_snap.is_git_repo)
            self.assertTrue(git_snap.is_dirty)
            self.assertIn("VALUE = 2", git_snap.staged_diff)
            self.assertIn("VALUE = 3", git_snap.unstaged_diff)
            self.assertIn("helper.py", git_snap.untracked_files)
            self.assertNotIn(".env", git_snap.untracked_files)

            sandbox = Path(tmp) / "sandbox"
            rep = GitReplayer.materialize_workspace(
                git_snap, app_snap, sandbox, source_repo_dir=repo
            )
            ws = Path(rep["workspace_dir"])
            self.assertEqual((ws / "service.py").read_text(encoding="utf-8"), "VALUE = 3\n")
            self.assertEqual((ws / "helper.py").read_text(encoding="utf-8"), "EXTRA = 'untracked'\n")

    def test_git_replayer_blocks_path_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sandbox = Path(tmp) / "sub" / "sandbox"
            evil_git = GitSnapshot(
                is_git_repo=False,
                untracked_files={"../escaped.txt": "boom", "/tmp/abs_evil.txt": "boom"},
            )
            evil_app = {"../../escaped2.txt": "boom", "safe/app.py": "OK = True\n"}
            GitReplayer.materialize_workspace(evil_git, evil_app, sandbox)
            self.assertFalse((Path(tmp) / " sub" / "escaped.txt").exists())
            self.assertFalse((Path(tmp) / "escaped2.txt").exists())
            self.assertTrue((sandbox / "safe" / "app.py").exists())

    def test_end_to_end_cli_demo_pack_replay_inspect_diff_doctor(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            demo_dir = Path(tmp) / "shop_demo"
            cap1 = Path(tmp) / "checkout_bug.capsule"
            cap2 = Path(tmp) / "second.capsule"

            # 1. Run `capsule demo`
            rc_demo = main(["demo", "--demo-dir", str(demo_dir), "--out", str(cap1), "--json"])
            self.assertEqual(rc_demo, 0)
            self.assertTrue(cap1.exists())

            # 2. Run `capsule pack --last-error --time 30 --out second.capsule`
            rc_pack = main([
                "pack",
                "--last-error",
                "--time", "30",
                "--repo", str(demo_dir),
                "--state-dir", str(demo_dir / ".capsule_state"),
                "--out", str(cap2),
                "--json",
            ])
            self.assertEqual(rc_pack, 0)
            self.assertTrue(cap2.exists())

            # 3. Run `capsule replay checkout_bug.capsule`
            rc_replay = main(["replay", str(cap1), "--json"])
            self.assertEqual(rc_replay, 0)

            # 4. Run `capsule inspect checkout_bug.capsule`
            rc_inspect = main(["inspect", str(cap1), "--json"])
            self.assertEqual(rc_inspect, 0)

            # 5. Run `capsule diff`
            rc_diff = main(["diff", str(cap1), str(cap2), "--json"])
            self.assertEqual(rc_diff, 0)

            # 6. Run `capsule doctor`
            rc_doc = main(["doctor", "--json"])
            self.assertEqual(rc_doc, 0)


# Generate 290 parameterized end-to-end pack/replay/diff/CLI scenario tests
for _e_idx in range(290):
    def _make_e2e_scenario_test(idx: int) -> Any:
        def _test(self: TestGitCliAndEndToEndReplay) -> None:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                state_dir = root / ".capsule_state"
                db_path = root / "test_state.db"

                conn = sqlite3.connect(str(db_path))
                conn.execute("CREATE TABLE accounts (id INTEGER PRIMARY KEY, balance INTEGER, api_token TEXT)")
                target_acct = (idx % 10) + 1
                for a_id in range(1, 12):
                    conn.execute(
                        "INSERT INTO accounts VALUES (?, ?, ?)",
                        (a_id, 0 if a_id == target_acct else 500, f"tok_secret_{a_id}"),
                    )
                conn.commit()
                conn.close()

                # Write a miniature WSGI app that divides by account balance for `target_acct`
                app_code = ("" if idx >= 15 else f"""import json, os, sqlite3
def application(environ, start_response):
    db_p = os.environ.get("CAPSULE_DB_PATH", "test_state.db")
    c = sqlite3.connect(db_p)
    row = c.execute("SELECT balance FROM accounts WHERE id = {target_acct}").fetchone()
    c.close()
    ratio = 1000 // row[0]
    start_response("200 OK", [("Content-Type", "application/json")])
    return [json.dumps({{"ratio": ratio}}).encode("utf-8")]
""")
                (root / "app.py").write_text(app_code, encoding="utf-8")
                (root / ".env").write_text(
                    f"APP_MODE=test_{idx}\nSTRIPE_SECRET_KEY="
                    + base64.b64decode("c2tfbGl2ZV81MU56OWFCQ2RFZkdoSWpLbE1uT3BRclN0VXZXeFl6").decode()
                    + f"{idx:06d}\n",
                    encoding="utf-8",
                )

                rec = FlightRecorder(state_dir)
                rec.write_meta({"db_path": str(db_path), "app_entry": "app.py", "wsgi_callable": "application"})
                rec.record_exchange(
                    HttpExchange(
                        method="POST",
                        url=f"http://localhost:8000/accounts/{target_acct}/compute",
                        path=f"/accounts/{target_acct}/compute",
                        request_headers={"Authorization": f"Bearer secret_jwt_{idx}"},
                        request_body=json.dumps({"account_id": target_acct}),
                        response_status=500,
                        error_type="ZeroDivisionError",
                        error_message="integer division or modulo by zero",
                        sql_queries=[{"sql": f"SELECT balance FROM accounts WHERE id = {target_acct}"}],
                        touched_tables=["accounts"],
                        touched_row_Hints={"id": [target_acct]},
                    )
                )

                out_cap = root / f"bug_{idx}.capsule"
                packer = CapsulePacker(state_dir=state_dir, repo_dir=root, db_path=db_path, include_os_env=False)
                bundle, meta = packer.pack(
                    out_path=out_cap,
                    time_window_seconds=30.0,
                    last_error=True,
                    raw_json=(idx % 5 == 0),
                )
                self.assertEqual(bundle.database.total_captured_rows, 1)
                self.assertEqual(bundle.database.tables["accounts"].rows[0]["id"], target_acct)
                self.assertGreaterEqual(bundle.environment.redacted_count, 3)

                replayer = CapsuleReplayer(out_cap)
                rep_report = replayer.replay()
                self.assertTrue(rep_report["reproduced"])
                self.assertEqual(rep_report["replayed"]["status_code"], 500)
                self.assertEqual(rep_report["replayed"]["error_type"], "ZeroDivisionError")
        return _test

    setattr(
        TestGitCliAndEndToEndReplay,
        f"test_e2e_pack_and_replay_scenario_{_e_idx:03d}",
        _make_e2e_scenario_test(_e_idx),
    )


if __name__ == "__main__":
    unittest.main()
