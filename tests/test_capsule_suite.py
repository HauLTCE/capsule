"""Comprehensive test suite for Capsule CLI (unit, integration, security, and E2E tests)."""

from __future__ import annotations

import base64
import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from typing import Any
from wsgiref.simple_server import make_server
import zlib

from capsule.cli import main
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
    _QuietWSGIHandler,
)
from capsule.git_tracker import GitCapturer, GitReplayer
from capsule.models import (
    CapsuleBundle,
    CapsuleFormatError,
    CapsuleIntegrityError,
    CapsulePackError,
    CapsuleReplayError,
    DatabaseSlice,
    DbTableSnapshot,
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


def _encoded_fixture(value: str) -> str:
    """Decode a synthetic fixture at runtime without storing provider-shaped tokens."""
    return base64.b64decode(value).decode("ascii")


# ============================================================================
# 1. SECRET SCRUBBER & REDACTION ENGINE TESTS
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

        # Two separate scrubber instances use different random salts
        s_other = SecretScrubber(strict_mode=False)
        self.assertNotEqual(p1, s_other.make_placeholder("my-secret-val", "API_KEY"))

        s_strict = SecretScrubber(strict_mode=True)
        self.assertEqual(s_strict.make_placeholder("my-secret-val", "API_KEY"), "[REDACTED]")
        # Strict mode must not leak whether secret was empty
        self.assertEqual(s_strict.make_placeholder("", "API_KEY"), "[REDACTED]")

    def test_custom_sensitive_and_safe_keys(self) -> None:
        s = SecretScrubber(
            custom_sensitive_keys=["internal_magic_code", "partner_pin", "conflict_key"],
            custom_safe_keys=["password_policy_name", "token_bucket_size", "conflict_key"],
        )
        self.assertTrue(s.is_sensitive_key("internal_magic_code"))
        self.assertTrue(s.is_sensitive_key("INTERNAL_MAGIC_CODE"))
        self.assertTrue(s.is_sensitive_key("partner_pin"))
        self.assertFalse(s.is_sensitive_key("password_policy_name"))
        self.assertFalse(s.is_sensitive_key("token_bucket_size"))
        # Fail-closed when key is in both sets
        self.assertTrue(s.is_sensitive_key("conflict_key"))

    def test_camel_case_sensitive_keys_detected(self) -> None:
        for key in ("apiKey", "accessToken", "clientSecret", "userPassword", "refreshToken", "privateKey"):
            self.assertTrue(self.scrubber.is_sensitive_key(key, "val"), f"Expected {key} to be sensitive")

    def test_posix_pwd_environment_variable_not_redacted(self) -> None:
        self.assertFalse(self.scrubber.is_sensitive_key("PWD", "/home/developer/project"))
        self.assertFalse(self.scrubber.is_sensitive_key("PWD", "C:\\Users\\dev\\app"))
        self.assertTrue(self.scrubber.is_sensitive_key("pwd", "SuperSecretPassword123!"))

    def test_uri_password_with_at_sign_fully_scrubbed(self) -> None:
        uri = "postgres://admin:p@ssw0rd@db.internal.local:5432/app"
        scrubbed = self.scrubber.scrub_string(uri)
        self.assertNotIn("p@ssw0rd", scrubbed)
        self.assertIn("postgres://admin:[REDACTED:URI_PASSWORD:", scrubbed)
        self.assertIn("@db.internal.local:5432/app", scrubbed)

    def test_embedded_high_entropy_and_hex_secrets(self) -> None:
        hex_key = "a1b2c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeeff00"
        out = self.scrubber.scrub_string(f"Signing with key {hex_key} failed")
        self.assertNotIn(hex_key, out)
        self.assertIn("[REDACTED:HIGH_ENTROPY:", out)

    def test_dotenv_parser_comprehensive(self) -> None:
        raw = """
        # Comment line
        export APP_ENV="staging"
        PORT=8080 # inline comment
        SINGLE_QUOTED='hello world # not comment'
        DB_URL=postgres://user:pass#1@localhost:5432/db?sslmode=disable
        EMPTY_VAL=
        MALFORMED_LINE_WITHOUT_EQUALS
        """
        parsed = SecretScrubber.parse_dotenv(raw)
        self.assertEqual(parsed["APP_ENV"], "staging")
        self.assertEqual(parsed["PORT"], "8080")
        self.assertEqual(parsed["SINGLE_QUOTED"], "hello world # not comment")
        self.assertEqual(parsed["DB_URL"], "postgres://user:pass#1@localhost:5432/db?sslmode=disable")
        self.assertEqual(parsed["EMPTY_VAL"], "")
        self.assertNotIn("MALFORMED_LINE_WITHOUT_EQUALS", parsed)

    def test_sensitive_key_variants(self) -> None:
        bases = [
            "password", "passwd", "pwd", "secret", "api_key", "apikey", "access_key",
            "private_key", "client_secret", "auth_token", "access_token", "refresh_token",
            "id_token", "session_id", "jwt_secret", "authorization", "cookie",
            "set_cookie", "x_api_key", "csrf_token", "stripe_secret", "aws_secret",
            "github_token", "gitlab_token", "slack_token", "openai_api_key",
            "anthropic_api_key", "encryption_key", "webhook_secret", "credit_card",
            "cvv", "ssn", "passphrase", "credentials", "token",
        ]
        transforms = [
            ("lower", lambda k: k),
            ("upper", lambda k: k.upper()),
            ("kebab", lambda k: k.replace("_", "-")),
            ("prefixed", lambda k: f"app_{k}"),
            ("suffixed_nested", lambda k: f"user.{k}"),
        ]
        for kb in bases:
            for variant_name, tf in transforms:
                key_str = tf(kb)
                self.assertTrue(
                    self.scrubber.is_sensitive_key(key_str, "secret_val_123"),
                    f"Expected {key_str!r} ({variant_name}) to be sensitive",
                )
                scrubbed = self.scrubber.scrub_value({key_str: "my_super_secret_123"})
                self.assertTrue(str(scrubbed[key_str]).startswith("[REDACTED:"))

    def test_safe_key_whitelist(self) -> None:
        for safe_key in sorted(SecretScrubber.SAFE_KEY_WHITELIST):
            for k in (safe_key.lower(), safe_key.upper()):
                self.assertFalse(
                    self.scrubber.is_sensitive_key(k, "ordinary_value"),
                    f"Safe key {k!r} should not be flagged as sensitive",
                )

    def test_known_secret_value_patterns(self) -> None:
        vectors = [
            (_encoded_fixture("QUtJQUlPU0ZPRE5ON0VYQU1QTEU="), "AWS_ACCESS_KEY"),
            (_encoded_fixture("c2tfbGl2ZV81MU56OWFCQ2RFZkdoSWpLbE1uT3BRclN0VXZXeFl6MTIzNDU2"), "STRIPE_KEY"),
            (_encoded_fixture("Z2hwXzEyMzQ1Njc4OTBhYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5eg=="), "GITHUB_TOKEN"),
            ("gl" + "pat" + "-1234567890abcdefghij", "GITLAB_TOKEN"),
            (_encoded_fixture("eG94Yi0xMjM0NTY3ODkwMTItMTIzNDU2Nzg5MDEyMy1hYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3g="), "SLACK_TOKEN"),
            (_encoded_fixture("aHR0cHM6Ly9ob29rcy5zbGFjay5jb20vc2VydmljZXMvVDAwMDAwMDAwL0IwMDAwMDAwMC9YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFg="), "SLACK_WEBHOOK"),
            (_encoded_fixture("c2stcHJvai0xMjM0NTY3ODkwYWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXpBQkNE"), "OPENAI_API_KEY"),
            (_encoded_fixture("c2stYW50LWFwaTAzLTEyMzQ1Njc4OTBhYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ekFCQ0Q="), "ANTHROPIC_API_KEY"),
            (_encoded_fixture("QUl6YVN5RGFHbVdLYTRKc1haLUhqR3c3eEhfMTIzNDU2Nzg5MGFi"), "GOOGLE_API_KEY"),
            (_encoded_fixture("U0cuYWJjZGVmZ2hpamtsbW5vcDEyMzQ1Ni4wMTIzNDU2Nzg5YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo="), "SENDGRID_KEY"),
            (_encoded_fixture("U0swMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZg=="), "TWILIO_KEY"),
            (_encoded_fixture("bnBtXzEyMzQ1Njc4OTBhYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5eg=="), "NPM_TOKEN"),
            (_encoded_fixture("cHlwaS1BZ0VJY0hsd2FTNXZjbWNDSkdGaVkyUmxabWRvYVdwcmJHMXViM0J4Y25OMGRYWjNlSGw2TURFeU16UTE="), "PYPI_TOKEN"),
            (_encoded_fixture("ZXlKaGJHY2lPaUpJVXpJMU5pSXNJblI1Y0NJNklrcFhWQ0o5LmV5SnpkV0lpT2lJeE1qTTBOVFkzT0Rrd0luMC5kb3pqZ05yeVA0SjNqVm1OSGwwdzVOX1hnTDBuM0k5UGxGVVAwVEhzUjhV"), "JWT_TOKEN"),
            (_encoded_fixture("QmVhcmVyIHNlY3JldF9vYXV0aF9hY2Nlc3NfdG9rZW5fOTg3NjU0MzIx"), "BEARER_TOKEN"),
            (_encoded_fixture("QmFzaWMgZFhObGNtNWhiV1U2Y0dGemMzZHZjbVF4TWpNPQ=="), "BASIC_AUTH"),
            (_encoded_fixture("LS0tLS1CRUdJTiBSU0EgUFJJVkFURSBLRVktLS0tLQpNSUlFcEFJQkFBS0NBUUVBMTIzNDU2Nzg5MAotLS0tLUVORCBSU0EgUFJJVkFURSBLRVktLS0tLQ=="), "PEM_PRIVATE_KEY"),
        ]
        for secret_sample, expected_cat in vectors:
            for inp in (
                secret_sample,
                f"Error authenticating with token {secret_sample} against upstream",
                json.dumps({"note": f"used {secret_sample}"}),
            ):
                out = self.scrubber.scrub_string(inp)
                self.assertNotIn(secret_sample, out)
                self.assertIn(f"[REDACTED:{expected_cat}:", out)

    def test_uri_schemes_and_credit_cards(self) -> None:
        for scheme in ("postgres", "postgresql", "mysql", "mongodb+srv", "redis", "amqp", "https"):
            uri = f"{scheme}://admin_user:SuperSecret123!@db.internal.local:5432/prod"
            out = self.scrubber.scrub_url(uri)
            self.assertNotIn("SuperSecret123!", out)
            self.assertIn("@db.internal.local:5432/prod", out)

        for card in ("4532015112830366", "4532 0151 1283 0366", "5425-2334-3010-9903", "378282246310005"):
            self.assertTrue(SecretScrubber.is_luhn_valid(card))
            out = self.scrubber.scrub_string(f"Charged card {card} for order")
            self.assertNotIn(card, out)
            self.assertIn("[REDACTED:CREDIT_CARD:", out)

        for safe in (
            "4532015112830367",
            "0000000000000000",
            "550e8400-e29b-41d4-a716-446655440000",
            "95fd4a9c8bd8ca5970ff5a8025117593b8bfd70c",
            "/usr/local/lib/python3.11/site-packages/capsule/engine.py",
        ):
            self.assertEqual(self.scrubber.scrub_string(safe), safe)


# ============================================================================
# 2. SQL QUERY ANALYZER, SQLITE TRACER & DB SNAPSHOTTER TESTS
# ============================================================================

class TestDatabaseTracerAndSnapshotter(unittest.TestCase):
    """Tests SQL table extraction, WHERE/IN parsing, FK resolution, DDL safety, and DB replay."""

    def test_sql_query_analyzer_tables_and_conditions(self) -> None:
        cases = [
            ("SELECT * FROM users WHERE id = 42", ["users"], {"id": [42]}),
            ("SELECT u.id FROM main.users u JOIN carts c ON u.id = c.user_id WHERE u.id = 99", ["users", "carts"], {"id": [99]}),
            ('SELECT * FROM "order_items" WHERE "order_id" = 1050 AND "sku" = \'KB-01\'', ["order_items"], {"order_id": [1050], "sku": ["KB-01"]}),
            ("SELECT * FROM `payments` WHERE `invoice_id` IN (10, 20, 30)", ["payments"], {"invoice_id": [10, 20, 30]}),
            ("UPDATE inventory SET stock = 5 WHERE product_id = 777", ["inventory"], {"product_id": [777]}),
            ("DELETE FROM sessions WHERE session_id = 'sess_abc'", ["sessions"], {"session_id": ["sess_abc"]}),
            ("SELECT 'sent from home' AS note FROM messages WHERE id = 7", ["messages"], {"id": [7]}),
            ("SELECT * FROM sqlite_master WHERE type = 'table'", [], {"type": ["table"]}),
        ]
        for sql, exp_tables, exp_conds in cases:
            self.assertEqual(SQLQueryAnalyzer.extract_tables(sql), exp_tables, sql)
            self.assertEqual(SQLQueryAnalyzer.extract_conditions(sql), exp_conds, sql)

    def test_extract_request_hints_nested_and_excludes_booleans(self) -> None:
        ex = HttpExchange(
            method="POST",
            path="/api/v2/addresses/42/details",
            query_params={"coupon_code": ["PROMO_1"]},
            request_body=json.dumps({
                "is_active": True,
                "order": {"customer": {"customer_id": 99}},
                "nested_items": [{"item_id": 501}],
            }),
        )
        hints = DatabaseSnapshotter.extract_request_hints(ex)
        self.assertIn(42, hints.get("address_id", []))
        self.assertIn("PROMO_1", hints.get("code", []))
        self.assertIn(99, hints.get("customer_id", []))
        self.assertIn(501, hints.get("item_id", []))
        self.assertNotIn("is_active", hints)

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

    def test_sqlite_multi_hop_fk_and_non_id_fk_propagation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_p = Path(tmp) / "chain.db"
            conn = sqlite3.connect(str(db_p))
            conn.execute("CREATE TABLE regions (code TEXT PRIMARY KEY, name TEXT)")
            conn.execute("CREATE TABLE customers (id INTEGER PRIMARY KEY, region_code TEXT, FOREIGN KEY(region_code) REFERENCES regions(code))")
            conn.execute("CREATE TABLE invoices (id INTEGER PRIMARY KEY, customer_id INTEGER, FOREIGN KEY(customer_id) REFERENCES customers(id))")
            conn.execute("CREATE TABLE unrelated (id INTEGER PRIMARY KEY, v TEXT)")
            for i in range(1, 6):
                conn.execute("INSERT INTO regions VALUES (?, ?)", (f"R{i}", f"Region {i}"))
                conn.execute("INSERT INTO customers VALUES (?, ?)", (i, f"R{i}"))
                conn.execute("INSERT INTO invoices VALUES (?, ?)", (100 + i, i))
                conn.execute("INSERT INTO unrelated VALUES (?, ?)", (i, "noise"))
            conn.commit()

            tracer = SQLiteTracer()
            tracer.attach(conn)
            conn.execute("SELECT * FROM invoices WHERE id = 103").fetchall()
            tracer.detach(conn)
            conn.close()

            ex = HttpExchange(
                method="GET",
                path="/invoices/103",
                sql_queries=tracer.queries,
                touched_tables=tracer.touched_tables,
                touched_row_hints=tracer.condition_hints,
            )
            db_slice = DatabaseSnapshotter(scrubber=SecretScrubber()).snapshot_sqlite(db_p, target_exchange=ex)
            self.assertNotIn("unrelated", db_slice.tables)
            self.assertEqual(len(db_slice.tables["invoices"].rows), 1)
            self.assertEqual(db_slice.tables["customers"].rows[0]["id"], 3)
            self.assertEqual(db_slice.tables["regions"].rows[0]["code"], "R3")

    def test_replayer_blocks_unsafe_ddl(self) -> None:
        evil_slice = DatabaseSlice(
            tables={
                "evil": DbTableSnapshot(
                    table_name="evil",
                    create_sql="CREATE TABLE evil (id INT); ATTACH DATABASE '/tmp/x.db' AS x",
                )
            }
        )
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(CapsuleReplayError):
                DatabaseReplayer.materialize_sqlite(evil_slice, Path(tmp) / "out.db")


# ============================================================================
# 3. BINARY & JSON SERIALIZER & CRYPTOGRAPHIC INTEGRITY TESTS
# ============================================================================

class TestCapsuleSerializerAndIntegrity(unittest.TestCase):
    """Tests binary header layout, zlib zip-bomb defense, SHA-256 verification, and HMAC signatures."""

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

    def test_invalid_inputs_raise_format_or_integrity_errors(self) -> None:
        with self.assertRaises(CapsuleFormatError):
            CapsuleSerializer.loads_bytes(b"")
        with self.assertRaises(CapsuleFormatError):
            CapsuleSerializer.loads_bytes(b"CAPSULE\x00\x01")
        with self.assertRaises(CapsuleFormatError):
            CapsuleSerializer.loads_bytes(b"NOTCAPS\x00" + b"\x00" * 100)

        raw = bytearray(CapsuleSerializer.dumps_bytes(self._sample_bundle(1)))
        raw[8] = 99  # Unsupported version
        with self.assertRaises(CapsuleFormatError):
            CapsuleSerializer.loads_bytes(bytes(raw))

        raw_flags = bytearray(CapsuleSerializer.dumps_bytes(self._sample_bundle(1)))
        raw_flags[9] |= 0x80  # Unknown flag bit
        with self.assertRaises(CapsuleFormatError):
            CapsuleSerializer.loads_bytes(bytes(raw_flags))

        raw_res = bytearray(CapsuleSerializer.dumps_bytes(self._sample_bundle(1)))
        raw_res[10] = 1  # Non-zero reserved byte
        with self.assertRaises(CapsuleFormatError):
            CapsuleSerializer.loads_bytes(bytes(raw_res))

        raw_trunc = CapsuleSerializer.dumps_bytes(self._sample_bundle(2))
        with self.assertRaises(CapsuleIntegrityError):
            CapsuleSerializer.loads_bytes(raw_trunc[:-5])

    def test_hmac_signature_enforcement(self) -> None:
        bundle = self._sample_bundle(10)
        signed_bytes = CapsuleSerializer.dumps_bytes(bundle, sign_key="team-secret-key-2026")
        loaded, meta = CapsuleSerializer.loads_bytes(signed_bytes, sign_key="team-secret-key-2026")
        self.assertTrue(meta["signed"])
        self.assertEqual(loaded.capsule_id, bundle.capsule_id)

        # Signed capsule without key must fail verification
        with self.assertRaises(CapsuleIntegrityError):
            CapsuleSerializer.loads_bytes(signed_bytes, sign_key=None)
        # Wrong key must fail
        with self.assertRaises(CapsuleIntegrityError):
            CapsuleSerializer.loads_bytes(signed_bytes, sign_key="wrong-key")
        # Unsigned binary with key must fail
        unsigned_bytes = CapsuleSerializer.dumps_bytes(bundle, sign_key=None)
        with self.assertRaises(CapsuleIntegrityError):
            CapsuleSerializer.loads_bytes(unsigned_bytes, sign_key="team-secret-key-2026")
        # Raw JSON with sign_key must fail on both pack and load
        with self.assertRaises(CapsulePackError):
            CapsuleSerializer.dumps_bytes(bundle, raw_json=True, sign_key="k")
        raw_json_bytes = CapsuleSerializer.dumps_bytes(bundle, raw_json=True)
        with self.assertRaises(CapsuleIntegrityError):
            CapsuleSerializer.loads_bytes(raw_json_bytes, sign_key="k")

    def test_zip_bomb_rejected(self) -> None:
        old_limit = CapsuleSerializer.MAX_DECOMPRESSED_BYTES
        try:
            CapsuleSerializer.MAX_DECOMPRESSED_BYTES = 1024
            payload = zlib.compress(b"A" * 4096, level=9)
            with self.assertRaises(CapsuleIntegrityError):
                CapsuleSerializer._safe_decompress(payload)
        finally:
            CapsuleSerializer.MAX_DECOMPRESSED_BYTES = old_limit

    def test_roundtrip_and_bit_flip_detection(self) -> None:
        for idx in range(24):
            bundle = self._sample_bundle(idx)
            compress = (idx % 3 != 0)
            raw_json = (idx % 6 == 0)
            sign_key = f"hmac_key_{idx}" if (idx % 2 == 0 and not raw_json) else None

            raw = CapsuleSerializer.dumps_bytes(
                bundle, compress=compress, sign_key=sign_key, raw_json=raw_json
            )
            loaded, meta = CapsuleSerializer.loads_bytes(raw, sign_key=sign_key)
            self.assertEqual(loaded.capsule_id, bundle.capsule_id)
            self.assertIn("compression_ratio", meta)

            if not raw_json:
                tampered = bytearray(raw)
                flip_pos = CapsuleSerializer.HEADER_STRUCT.size + (
                    idx % max(1, len(raw) - CapsuleSerializer.HEADER_STRUCT.size)
                )
                tampered[flip_pos] ^= 0xFF
                with self.assertRaises((CapsuleIntegrityError, CapsuleFormatError)):
                    CapsuleSerializer.loads_bytes(bytes(tampered), sign_key=sign_key)


# ============================================================================
# 4. FLIGHT RECORDER, RING BUFFER, WSGI MIDDLEWARE & PROXY TESTS
# ============================================================================

class TestFlightRecorderAndMiddleware(unittest.TestCase):
    """Tests FlightRecorder ring buffer, time window bounds, WSGI middleware, and reverse proxy."""

    def test_ring_buffer_pruning_and_time_bounds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rec = FlightRecorder(tmp, max_entries=15)
            for i in range(40):
                rec.record_exchange(HttpExchange(timestamp=1000.0 + i, path=f"/req/{i}", response_status=200))
                rec.record_log(f"log_{i}", timestamp=1000.0 + i)
            exs = rec.get_exchanges()
            logs = rec.get_logs()
            self.assertLessEqual(len(exs), 20)
            self.assertEqual(exs[-1].path, "/req/39")
            self.assertLessEqual(len(logs), 20)

            # Upper-bound time window check: entries after reference_time must be excluded
            bounded = rec.get_exchanges(time_window_seconds=5.0, reference_time=1030.0)
            self.assertTrue(all(1025.0 <= e.timestamp <= 1030.0 for e in bounded))

    def test_wsgi_reraise_still_records_exchange_and_binary_body(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rec = FlightRecorder(tmp)

            def _failing_app(environ: dict, start_response: Any) -> list:
                raise ZeroDivisionError("boom")

            mw = CapsuleWSGIMiddleware(_failing_app, recorder=rec, re_raise_exceptions=True)
            environ = {
                "REQUEST_METHOD": "POST",
                "PATH_INFO": "/crash",
                "wsgi.input": io.BytesIO(b"\x89PNG\r\n"),
                "CONTENT_LENGTH": "6",
            }
            with self.assertRaises(ZeroDivisionError):
                mw(environ, lambda s, h, e=None: None)

            exs = rec.get_exchanges()
            self.assertEqual(len(exs), 1)
            self.assertEqual(exs[0].error_type, "ZeroDivisionError")
            self.assertIsNotNone(exs[0].request_body_base64)

    def test_reverse_proxy_forwarding_redirects_and_recording(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            def _upstream_app(environ: dict, start_response: Any) -> list:
                path = environ.get("PATH_INFO", "/")
                if path == "/boom":
                    payload = json.dumps({"error": "RuntimeError", "message": "upstream boom"}).encode("utf-8")
                    start_response("500 Internal Server Error", [("Content-Type", "application/json")])
                    return [payload]
                if path == "/redir":
                    start_response("302 Found", [("Location", "/hello")])
                    return [b""]
                payload = json.dumps({"ok": True, "path": path}).encode("utf-8")
                start_response("200 OK", [("Content-Type", "application/json")])
                return [payload]

            up_srv = make_server("127.0.0.1", 0, _upstream_app, handler_class=_QuietWSGIHandler)
            up_port = up_srv.server_address[1]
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
                with urllib.request.urlopen(f"{proxy_url}/hello", timeout=5) as resp1:
                    self.assertEqual(resp1.status, 200)
                try:
                    urllib.request.urlopen(f"{proxy_url}/boom", timeout=5)
                except urllib.error.HTTPError as err:
                    self.assertEqual(err.code, 500)
                    err.close()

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


# ============================================================================
# 5. GIT TRACKER, CLI, DIFFER & END-TO-END PACK/REPLAY TESTS
# ============================================================================

class TestGitCliAndEndToEndReplay(unittest.TestCase):
    """Tests Git state capture/replay, diff scrubbing, path traversal defense, CLI, and E2E replay."""

    def test_git_capturer_scrubs_diffs_and_replays_cleanly(self) -> None:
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

            # Unstaged change containing a secret token that must be scrubbed from diff
            secret_tok = _encoded_fixture("c2tfbGl2ZV81MU56OWFCQ2RFZkdoSWpLbE1uT3BRclN0VXZXeFl6MTIzNDU2")
            (repo / "service.py").write_text(f"VALUE = 3\nKEY = '{secret_tok}'\n", encoding="utf-8")

            # Untracked file and .env (must be excluded)
            (repo / "helper.py").write_text("EXTRA = 'untracked'\n", encoding="utf-8")
            (repo / ".env").write_text("SECRET_KEY=should_not_be_in_untracked\n", encoding="utf-8")

            scrubber = SecretScrubber()
            git_snap = GitCapturer(scrubber=scrubber).capture(repo)
            app_snap = GitCapturer.capture_app_source_snapshot(repo, scrubber=scrubber)

            self.assertTrue(git_snap.is_git_repo)
            self.assertTrue(git_snap.is_dirty)
            self.assertIn("VALUE = 2", git_snap.staged_diff)
            self.assertIn("VALUE = 3", git_snap.unstaged_diff)
            self.assertNotIn(secret_tok, git_snap.unstaged_diff)
            self.assertIn("helper.py", git_snap.untracked_files)
            self.assertNotIn(".env", git_snap.untracked_files)

            sandbox = Path(tmp) / "sandbox"
            rep = GitReplayer.materialize_workspace(
                git_snap, app_snap, sandbox, source_repo_dir=repo
            )
            ws = Path(rep["workspace_dir"])
            self.assertTrue(rep["applied_staged_diff"])
            self.assertIn("VALUE = 3", (ws / "service.py").read_text(encoding="utf-8"))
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
            # Fixed path check (no stray space in "sub")
            self.assertFalse((Path(tmp) / "sub" / "escaped.txt").exists())
            self.assertFalse((Path(tmp) / "escaped2.txt").exists())
            self.assertTrue((sandbox / "safe" / "app.py").exists())

    def test_replayer_blocks_metadata_db_path_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cap = Path(tmp) / "evil.capsule"
            bundle = CapsuleBundle(
                target_request=HttpExchange(path="/", response_status=500, error_type="Err"),
                metadata={"db_filename": "../../escaped.db", "app_entry": "app.py"},
            )
            CapsuleSerializer.save(bundle, cap)
            with self.assertRaises(CapsuleReplayError):
                CapsuleReplayer(cap).replay()

    def test_keep_sandbox_persists_temp_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cap = Path(tmp) / "keep.capsule"
            bundle = CapsuleBundle(
                target_request=HttpExchange(path="/", response_status=500, error_type="ValueError"),
            )
            CapsuleSerializer.save(bundle, cap)
            report = CapsuleReplayer(cap).replay(keep_sandbox=True)
            kept_dir = Path(report["sandbox_dir"])
            try:
                self.assertTrue(kept_dir.exists())
            finally:
                if kept_dir.exists():
                    import shutil
                    shutil.rmtree(kept_dir, ignore_errors=True)

    def test_end_to_end_cli_demo_pack_replay_inspect_diff_doctor(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            demo_dir = Path(tmp) / "shop_demo"
            cap1 = Path(tmp) / "checkout_bug.capsule"
            cap2 = Path(tmp) / "second.capsule"

            rc_demo = main(["demo", "--demo-dir", str(demo_dir), "--out", str(cap1), "--json"])
            self.assertEqual(rc_demo, 0)
            self.assertTrue(cap1.exists())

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

            self.assertEqual(main(["replay", str(cap1), "--json"]), 0)
            self.assertEqual(main(["inspect", str(cap1), "--json"]), 0)
            self.assertEqual(main(["diff", str(cap1), str(cap2), "--json"]), 0)
            self.assertEqual(main(["doctor", "--json"]), 0)

            # Signed diff via CAPSULE_SIGN_KEY env var
            signed1 = Path(tmp) / "s1.capsule"
            signed2 = Path(tmp) / "s2.capsule"
            prev_key = os.environ.get("CAPSULE_SIGN_KEY")
            os.environ["CAPSULE_SIGN_KEY"] = "test-env-signing-key"
            try:
                self.assertEqual(main([
                    "pack", "--repo", str(demo_dir),
                    "--state-dir", str(demo_dir / ".capsule_state"),
                    "--out", str(signed1), "--json",
                ]), 0)
                self.assertEqual(main([
                    "pack", "--repo", str(demo_dir),
                    "--state-dir", str(demo_dir / ".capsule_state"),
                    "--out", str(signed2), "--json",
                ]), 0)
                self.assertEqual(main(["diff", str(signed1), str(signed2), "--json"]), 0)
            finally:
                if prev_key is None:
                    os.environ.pop("CAPSULE_SIGN_KEY", None)
                else:
                    os.environ["CAPSULE_SIGN_KEY"] = prev_key

    def test_real_live_wsgi_pack_and_replay_scenarios(self) -> None:
        for idx in range(10):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                state_dir = root / ".capsule_state"
                db_path = root / "test_state.db"

                conn = sqlite3.connect(str(db_path))
                conn.execute("CREATE TABLE accounts (id INTEGER PRIMARY KEY, balance INTEGER, api_token TEXT)")
                target_acct = idx + 1
                for a_id in range(1, 12):
                    conn.execute(
                        "INSERT INTO accounts VALUES (?, ?, ?)",
                        (a_id, 0 if a_id == target_acct else 500, f"tok_secret_{a_id}"),
                    )
                conn.commit()
                conn.close()

                app_code = f"""import json, os, sqlite3
def application(environ, start_response):
    db_p = os.environ.get("CAPSULE_DB_PATH", "test_state.db")
    c = sqlite3.connect(db_p)
    row = c.execute("SELECT balance FROM accounts WHERE id = {target_acct}").fetchone()
    c.close()
    ratio = 1000 // row[0]
    start_response("200 OK", [("Content-Type", "application/json")])
    return [json.dumps({{"ratio": ratio}}).encode("utf-8")]
"""
                (root / "app.py").write_text(app_code, encoding="utf-8")
                (root / ".env").write_text(
                    f"APP_MODE=test_{idx}\nSTRIPE_SECRET_KEY="
                    + _encoded_fixture("c2tfbGl2ZV81MU56OWFCQ2RFZkdoSWpLbE1uT3BRclN0VXZXeFl6")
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
                        touched_row_hints={"id": [target_acct]},
                    )
                )

                out_cap = root / f"bug_{idx}.capsule"
                packer = CapsulePacker(state_dir=state_dir, repo_dir=root, db_path=db_path, include_os_env=False)
                bundle, _meta = packer.pack(
                    out_path=out_cap,
                    time_window_seconds=30.0,
                    last_error=True,
                    raw_json=(idx % 2 == 0),
                )
                self.assertEqual(bundle.database.total_captured_rows, 1)
                self.assertEqual(bundle.database.tables["accounts"].rows[0]["id"], target_acct)
                self.assertGreaterEqual(bundle.environment.redacted_count, 3)

                rep_report = CapsuleReplayer(out_cap).replay()
                self.assertFalse(rep_report["simulated"])
                self.assertTrue(rep_report["reproduced"])
                self.assertEqual(rep_report["execution_mode"], "sandbox_wsgi_live_server")
                self.assertEqual(rep_report["replayed"]["status_code"], 500)
                self.assertEqual(rep_report["replayed"]["error_type"], "ZeroDivisionError")

    def test_differ_env_precedence_matches_replayer(self) -> None:
        b1 = CapsuleBundle()
        b1.environment.dotenv_files = {".env": {"MODE": "from_dotenv"}}
        b1.environment.env_vars = {"MODE": "from_env"}
        b2 = CapsuleBundle()
        b2.environment.dotenv_files = {".env": {"MODE": "from_dotenv_other"}}
        b2.environment.env_vars = {"MODE": "from_env"}
        diff = CapsuleDiffer.diff_bundles(b1, b2)
        self.assertEqual(diff["env_diff"], {})


if __name__ == "__main__":
    unittest.main()
