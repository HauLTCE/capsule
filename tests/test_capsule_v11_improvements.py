"""Tests for Capsule v1.1.0 improvements and real open-source package integrations."""

from __future__ import annotations

import asyncio
import io
import json
import logging
import sqlite3
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from capsule import (
    CapsuleASGIMiddleware,
    CapsuleBundle,
    CapsuleExporter,
    CapsuleLogHandler,
    CapsulePacker,
    CapsuleReplayer,
    CapsuleSerializer,
    CapsuleWSGIMiddleware,
    DatabaseSnapshotter,
    FlightRecorder,
    HttpExchange,
    SQLQueryAnalyzer,
    SecretScrubber,
    main as cli_main,
    re_redact_bundle,
)


class TestCapsuleV11Improvements(unittest.TestCase):
    def test_asgi_middleware_captures_success_and_crash(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cap-asgi-") as tmp:
            rec = FlightRecorder(Path(tmp) / ".capsule_state")

            async def sample_asgi(scope, receive, send):
                body = b""
                while True:
                    msg = await receive()
                    body += msg.get("body", b"")
                    if not msg.get("more_body", False):
                        break
                if scope["path"] == "/boom":
                    raise ValueError("bad coupon payload")
                payload = json.dumps({"echo": body.decode("utf-8")}).encode("utf-8")
                await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
                await send({"type": "http.response.body", "body": payload})

            app = CapsuleASGIMiddleware(sample_asgi, recorder=rec, re_raise_exceptions=True)

            async def run_calls():
                # 1. Successful POST
                sent = []
                reqs = [{"type": "http.request", "body": b'{"cart_id":7}', "more_body": False}]
                async def recv1():
                    return reqs.pop(0) if reqs else {"type": "http.request", "body": b"", "more_body": False}
                async def send1(m):
                    sent.append(m)
                await app(
                    {"type": "http", "method": "POST", "path": "/ok", "query_string": b"x=1", "headers": [(b"content-type", b"application/json")]},
                    recv1,
                    send1,
                )

                # 2. Crashing POST
                reqs2 = [{"type": "http.request", "body": b'{"coupon":"ZERO"}', "more_body": False}]
                async def recv2():
                    return reqs2.pop(0) if reqs2 else {"type": "http.request", "body": b"", "more_body": False}
                with self.assertRaises(ValueError):
                    await app(
                        {"type": "http", "method": "POST", "path": "/boom", "query_string": b"", "headers": [(b"authorization", b"Bearer secret123")]},
                        recv2,
                        send1,
                    )

            asyncio.run(run_calls())
            exchanges = rec.get_exchanges()
            self.assertEqual(len(exchanges), 2)
            self.assertEqual(exchanges[0].response_status, 200)
            self.assertEqual(exchanges[1].response_status, 500)
            self.assertEqual(exchanges[1].error_type, "ValueError")
            self.assertIn("bad coupon payload", exchanges[1].error_message or "")

    def test_logging_handler_streams_into_flight_recorder(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cap-log-") as tmp:
            rec = FlightRecorder(Path(tmp) / ".capsule_state")
            handler = CapsuleLogHandler(recorder=rec, level=logging.WARNING)
            logger = logging.getLogger("capsule.test.handler")
            logger.setLevel(logging.DEBUG)
            logger.addHandler(handler)
            try:
                logger.info("ignored info")
                logger.warning("disk almost full")
                logger.error("checkout failed")
            finally:
                logger.removeHandler(handler)

            logs = rec.get_logs()
            self.assertEqual(len(logs), 2)
            self.assertEqual(logs[0]["level"], "WARNING")
            self.assertEqual(logs[1]["message"], "checkout failed")

    def test_exporters_curl_har_markdown_pytest_and_verify_redact(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cap-exp-") as tmp:
            root = Path(tmp)
            rec = FlightRecorder(root / ".capsule_state")
            ex = HttpExchange(
                method="POST",
                url="http://127.0.0.1:8000/api/orders",
                path="/api/orders",
                request_headers={"Content-Type": "application/json", "Authorization": "Bearer supersecret123456"},
                request_body='{"user_email":"alice@example.com","order_id":99,"hf":"hf_abcdefghijklmnopqrstuvwxyz123456"}',
                request_content_type="application/json",
                response_status=500,
                error_type="RuntimeError",
                error_message="failed from 203.0.113.42",
                traceback="Traceback...\nRuntimeError: failed",
            )
            rec.record_exchange(ex)

            cap_path = root / "signed.capsule"
            packer = CapsulePacker(state_dir=root / ".capsule_state", repo_dir=root, redact_pii=True)
            bundle, _ = packer.pack(out_path=cap_path, sign_key="team-secret-key")

            # Verify new secret pattern (HuggingFace) + PII scrubbing
            self.assertNotIn("hf_abcdefghijklmnopqrstuvwxyz123456", bundle.target_request.request_body)
            self.assertNotIn("alice@example.com", bundle.target_request.request_body)
            self.assertNotIn("203.0.113.42", bundle.target_request.error_message)

            # Exporters
            curl_cmd = CapsuleExporter.to_curl(bundle, target_base_url="http://localhost:9000")
            self.assertIn("curl -i -X POST", curl_cmd)
            self.assertIn("http://localhost:9000/api/orders", curl_cmd)

            har = CapsuleExporter.to_har(bundle)
            self.assertEqual(har["log"]["version"], "1.2")
            self.assertEqual(len(har["log"]["entries"]), 1)

            md = CapsuleExporter.to_markdown(bundle)
            self.assertIn("# Bug Report:", md)
            self.assertIn("RuntimeError", md)

            py_test = CapsuleExporter.to_pytest(bundle, "signed.capsule")
            self.assertIn("def test_capsule_regression", py_test)

            # Verify command + signed diff + re-redact
            ver = CapsuleSerializer.verify(cap_path, sign_key="team-secret-key")
            self.assertTrue(ver["valid"])
            self.assertTrue(ver["signed"])
            self.assertFalse(CapsuleSerializer.verify(cap_path, sign_key="wrong-key")["valid"])

            strict_path = root / "strict.capsule"
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertEqual(cli_main(["verify", str(cap_path), "--sign-key", "team-secret-key", "--json"]), 0)
                self.assertEqual(cli_main(["diff", str(cap_path), str(cap_path), "--sign-key", "team-secret-key", "--json"]), 0)
                self.assertEqual(cli_main(["redact", str(cap_path), "--out", str(strict_path), "--strict-redact", "--sign-key", "team-secret-key"]), 0)
                self.assertEqual(cli_main(["export", str(strict_path), "--format", "curl", "--sign-key", "team-secret-key"]), 0)
                self.assertEqual(cli_main(["status", "--state-dir", str(root / ".capsule_state"), "--json"]), 0)
                self.assertEqual(cli_main(["clear", "--state-dir", str(root / ".capsule_state")]), 0)
            self.assertEqual(len(rec.get_exchanges()), 0)

    def test_sql_analyzer_new_clauses_and_form_hints_and_selector(self) -> None:
        tables = SQLQueryAnalyzer.extract_tables("REPLACE INTO sessions (id, token) VALUES (1, 'x')")
        self.assertIn("sessions", tables)
        conds = SQLQueryAnalyzer.extract_conditions(
            "SELECT * FROM products WHERE sku LIKE '%MECH-99%' AND price BETWEEN 100 AND 500"
        )
        self.assertIn("MECH-99", conds["sku"])
        self.assertIn(100, conds["price"])
        self.assertIn(500, conds["price"])

        ex = HttpExchange(
            method="POST",
            path="/checkout",
            request_content_type="application/x-www-form-urlencoded",
            request_body="user_id=77&coupon_code=SAVE20",
            touched_row_Hints={"order_id": [55]},
        )
        self.assertEqual(ex.touched_row_hints, {"order_id": [55]})
        hints = DatabaseSnapshotter.extract_request_hints(ex)
        self.assertIn(77, hints["user_id"])
        self.assertIn("SAVE20", hints["code"])

        # Test selecting by request_id and status_code
        with tempfile.TemporaryDirectory(prefix="cap-sel-") as tmp:
            rec = FlightRecorder(Path(tmp) / ".capsule_state")
            e1 = HttpExchange(request_id="req-aaa-111", response_status=404, path="/missing")
            e2 = HttpExchange(request_id="req-bbb-222", response_status=500, path="/crash")
            rec.record_exchange(e1)
            rec.record_exchange(e2)
            t1, _ = rec.select_target_exchange(request_id="req-aaa")
            self.assertEqual(t1.request_id, "req-aaa-111")
            t2, _ = rec.select_target_exchange(status_code=404)
            self.assertEqual(t2.path, "/missing")

    def test_real_github_packages_wsgi_integration(self) -> None:
        """Integration test using real installed open-source packages (markdown, bs4, jinja2, sqlite3)."""
        import markdown as md_lib
        from bs4 import BeautifulSoup
        import jinja2

        with tempfile.TemporaryDirectory(prefix="cap-oss-") as tmp:
            root = Path(tmp)
            db_path = root / "blog.db"
            conn = sqlite3.connect(db_path)
            conn.execute("CREATE TABLE posts (id INTEGER PRIMARY KEY, title TEXT, body_md TEXT)")
            conn.execute("INSERT INTO posts VALUES (1, 'Hello', '**Bold** text')")
            conn.commit()
            conn.close()

            rec = FlightRecorder(root / ".capsule_state")
            tmpl = jinja2.Template("<article><h1>{{ title }}</h1>{{ html }}</article>")

            def blog_wsgi(environ, start_response):
                c = sqlite3.connect(db_path)
                try:
                    post_id = int(environ["PATH_INFO"].rsplit("/", 1)[-1])
                    row = c.execute("SELECT id, title, body_md FROM posts WHERE id = ?", (post_id,)).fetchone()
                    if row is None:
                        raise KeyError(f"Post {post_id} not found")
                    rendered_html = md_lib.markdown(row[2])
                    soup = BeautifulSoup(tmpl.render(title=row[1], html=rendered_html), "html.parser")
                    out = str(soup).encode("utf-8")
                    start_response("200 OK", [("Content-Type", "text/html")])
                    return [out]
                finally:
                    c.close()

            wrapped = CapsuleWSGIMiddleware(blog_wsgi, recorder=rec)
            # Trigger valid request then crash request
            for p in ("/posts/1", "/posts/999"):
                env = {"REQUEST_METHOD": "GET", "PATH_INFO": p, "QUERY_STRING": "", "wsgi.input": io.BytesIO(b"")}
                wrapped(env, lambda status, headers: None)

            cap_file = root / "blog_bug.capsule"
            bundle, _ = CapsulePacker(state_dir=root / ".capsule_state", repo_dir=root, db_path=db_path).pack(out_path=cap_file)
            self.assertEqual(bundle.target_request.error_type, "KeyError")
            self.assertTrue(CapsuleSerializer.verify(cap_file)["valid"])


if __name__ == "__main__":
    unittest.main()
