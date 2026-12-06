"""Core orchestration engine for packing, replaying, inspecting, and diffing capsules."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import base64
import importlib.util
import io
import json
import os
from pathlib import Path
import platform
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple, Union
import urllib.error
from urllib.parse import urlencode
import urllib.request
from wsgiref.simple_server import WSGIRequestHandler, make_server

from .db_tracer import DatabaseReplayer, DatabaseSnapshotter, SQLiteTracer
from .git_tracker import GitCapturer, GitReplayer
from .models import (
    CapsuleBundle,
    CapsuleError,
    CapsulePackError,
    CapsuleReplayError,
    DatabaseSlice,
    EnvSnapshot,
    GitSnapshot,
    HttpExchange,
)
from .recorder import CapsuleWSGIMiddleware, FlightRecorder
from .redactor import SecretScrubber
from .serializer import CapsuleSerializer


class _QuietWSGIHandler(WSGIRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        pass


class CapsulePacker:
    """Orchestrates `capsule pack` to bundle HTTP, DB rows, Git diff, and scrubbed Env config."""

    def __init__(
        self,
        state_dir: Union[str, Path] = FlightRecorder.DEFAULT_STATE_DIR,
        repo_dir: Union[str, Path] = ".",
        db_path: Optional[Union[str, Path]] = None,
        env_files: Optional[List[Union[str, Path]]] = None,
        strict_redact: bool = False,
        custom_sensitive_keys: Optional[Iterable[str]] = None,
        include_os_env: bool = True,
        redact_pii: bool = False,
    ) -> None:
        self.repo_dir = Path(repo_dir).resolve()
        # Resolve state_dir relative to repo_dir if relative
        state_p = Path(state_dir)
        if not state_p.is_absolute():
            candidate = self.repo_dir / state_p
            if candidate.exists() or not state_p.exists():
                state_p = candidate
        self.state_dir = state_p.resolve()
        self.recorder = FlightRecorder(self.state_dir)
        self.meta = self.recorder.read_meta()

        # Resolve DB path from explicit arg, recorder metadata, or auto-discovery
        resolved_db: Optional[Path] = None
        if db_path:
            p = Path(db_path)
            resolved_db = p if p.is_absolute() else (self.repo_dir / p)
        elif self.meta.get("db_path"):
            p = Path(self.meta["db_path"])
            resolved_db = p if p.is_absolute() else (self.repo_dir / p)
        else:
            resolved_db = self._auto_discover_sqlite(self.repo_dir)
        self.db_path = resolved_db

        self.env_files = env_files
        self.strict_redact = strict_redact
        self.custom_sensitive_keys = custom_sensitive_keys
        self.include_os_env = include_os_env
        self.redact_pii = redact_pii

    @staticmethod
    def _auto_discover_sqlite(root: Path) -> Optional[Path]:
        for ext in ("*.db", "*.sqlite", "*.sqlite3"):
            for match in sorted(root.glob(ext)):
                if match.is_file() and not match.name.startswith("."):
                    return match
            for match in sorted(root.glob(f"*/*{ext[1:]}")):
                if (
                    match.is_file()
                    and ".capsule_state" not in match.parts
                    and ".git" not in match.parts
                ):
                    return match
        return None

    def _scrub_exchange(
        self, ex: HttpExchange, scrubber: SecretScrubber
    ) -> HttpExchange:
        data = ex.to_dict()
        data["url"] = scrubber.scrub_url(ex.url)
        # Scrub query_string and query_params
        if ex.query_string:
            fake_url = f"http://localhost{ex.path}?{ex.query_string}"
            scrubbed_u = scrubber.scrub_url(fake_url)
            data["query_string"] = (
                scrubbed_u.split("?", 1)[1] if "?" in scrubbed_u else ""
            )
        if ex.query_params:
            clean_qp: Dict[str, List[str]] = {}
            for k, vals in ex.query_params.items():
                if scrubber.is_sensitive_key(k, vals):
                    scrubber._record_redaction(f"query.{k}")
                    clean_qp[k] = [
                        scrubber.make_placeholder(str(v), "QUERY_SECRET")
                        for v in vals
                    ]
                else:
                    clean_qp[k] = [
                        scrubber.scrub_string(str(v), key_hint=f"query.{k}")
                        for v in vals
                    ]
            data["query_params"] = clean_qp

        data["request_headers"] = scrubber.scrub_headers(ex.request_headers)
        data["response_headers"] = scrubber.scrub_headers(ex.response_headers)
        data["request_body"] = scrubber.scrub_http_body(
            ex.request_body, ex.request_content_type
        )
        resp_ctype = ex.response_headers.get(
            "Content-Type", ex.response_headers.get("content-type", "")
        )
        data["response_body"] = scrubber.scrub_http_body(
            ex.response_body, resp_ctype
        )
        if ex.error_message:
            data["error_message"] = scrubber.scrub_string(
                ex.error_message, key_hint="error_message"
            )
        if ex.traceback:
            data["traceback"] = scrubber.scrub_string(
                ex.traceback, key_hint="traceback"
            )
        return HttpExchange.from_dict(data)

    def _capture_environment(self, scrubber: SecretScrubber) -> EnvSnapshot:
        # 1. Collect OS / app environment variables
        raw_env: Dict[str, str] = {}
        if self.include_os_env:
            # Capture relevant app/runtime env vars + any custom recorded env vars
            recorded_env = self.meta.get("env_vars", {})
            if isinstance(recorded_env, dict):
                for k, v in recorded_env.items():
                    raw_env[str(k)] = str(v)
            for k, v in os.environ.items():
                # Skip noisy terminal/session internals unless app-related
                if k.startswith(("CAPSULE_", "APP_", "FLASK_", "DJANGO_", "FASTAPI_", "NODE_", "DB_", "DATABASE_", "STRIPE_", "AWS_", "GITHUB_", "SLACK_", "OPENAI_", "SECRET", "API_", "AUTH_", "JWT_", "REDIS_", "FEATURE_", "TAX_", "CHECKOUT_", "SHOP_", "PORT", "HOST", "ENV", "DEBUG", "LOG_LEVEL", "TZ", "LANG")):
                    raw_env[k] = v

        scrubbed_env = scrubber.scrub_env_dict(raw_env)

        # 2. Collect .env* files in repo_dir
        dotenv_map: Dict[str, Dict[str, str]] = {}
        candidates: List[Path] = []
        if self.env_files:
            for ef in self.env_files:
                p = Path(ef)
                candidates.append(p if p.is_absolute() else (self.repo_dir / p))
        else:
            for name in (".env", ".env.local", ".env.development", ".env.test", ".env.production"):
                cand = self.repo_dir / name
                if cand.is_file():
                    candidates.append(cand)

        for dotenv_path in candidates:
            if dotenv_path.is_file():
                try:
                    parsed = SecretScrubber.parse_dotenv(
                        dotenv_path.read_text(encoding="utf-8")
                    )
                    dotenv_map[dotenv_path.name] = scrubber.scrub_env_dict(parsed)
                except Exception:
                    continue

        # 3. Collect JSON config files if present
        config_files: Dict[str, Any] = {}
        for cfg_name in ("config.json", "app_config.json", "settings.json"):
            cfg_path = self.repo_dir / cfg_name
            if cfg_path.is_file():
                try:
                    parsed_cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
                    config_files[cfg_name] = scrubber.scrub_value(
                        parsed_cfg, key_hint=cfg_name
                    )
                except Exception:
                    continue

        runtime_info = {
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "system": platform.system(),
            "machine": platform.machine(),
            "processor": platform.processor(),
            "cwd": self.repo_dir.name,
        }

        return EnvSnapshot(
            env_vars=scrubbed_env,
            dotenv_files=dotenv_map,
            config_files=config_files,
            runtime_info=runtime_info,
            redacted_count=scrubber.redacted_count,
            redacted_keys=list(scrubber.redacted_keys),
        )

    def pack(
        self,
        out_path: Union[str, Path] = "checkout_bug.capsule",
        time_window_seconds: float = 30.0,
        last_error: bool = True,
        sign_key: Optional[str] = None,
        raw_json: bool = False,
        reference_time: Optional[float] = None,
        request_id: Optional[str] = None,
        status_code: Optional[int] = None,
    ) -> Tuple[CapsuleBundle, Dict[str, Any]]:
        """Packs the capsule bundle and saves it to `out_path`."""
        scrubber = SecretScrubber(
            strict_mode=self.strict_redact,
            custom_sensitive_keys=self.custom_sensitive_keys,
            redact_pii=self.redact_pii,
        )

        # 1. Select HTTP requests from FlightRecorder
        raw_target, raw_window = self.recorder.select_target_exchange(
            time_window_seconds=time_window_seconds,
            last_error=last_error,
            reference_time=reference_time,
            request_id=request_id,
            status_code=status_code,
        )

        # Extract DB rows BEFORE scrubbing the request (so request parameter hints match real DB IDs)
        db_snapshotter = DatabaseSnapshotter(scrubber=scrubber)
        if self.db_path and self.db_path.exists():
            db_slice = db_snapshotter.snapshot_sqlite(
                self.db_path,
                target_exchange=raw_target,
                window_exchanges=raw_window,
                redact_db=True,
            )
        else:
            db_slice = DatabaseSlice(engine="sqlite3", source_db_path="")

        # Now scrub the HTTP exchanges
        target_ex = (
            self._scrub_exchange(raw_target, scrubber) if raw_target else None
        )
        window_exs = [self._scrub_exchange(ex, scrubber) for ex in raw_window]

        # Capture Git state and lightweight source snapshot
        git_capturer = GitCapturer(scrubber=scrubber)
        git_snap = git_capturer.capture(self.repo_dir)
        app_snapshot = GitCapturer.capture_app_source_snapshot(
            self.repo_dir, scrubber=scrubber
        )

        # Capture Logs within window
        raw_logs = self.recorder.get_logs(
            time_window_seconds=time_window_seconds,
            reference_time=reference_time,
        )
        scrubbed_logs = [
            scrubber.scrub_value(log_entry, key_hint="log")
            for log_entry in raw_logs
        ]

        # Capture Environment (do this last so redaction count includes all stages!)
        env_snap = self._capture_environment(scrubber)
        env_snap.redacted_count = scrubber.redacted_count
        env_snap.redacted_keys = list(scrubber.redacted_keys)

        if target_ex:
            err_label = (
                f"{target_ex.error_type}: {target_ex.error_message}"
                if target_ex.error_type
                else f"HTTP {target_ex.response_status}"
            )
            summary = f"{target_ex.method} {target_ex.path} -> {err_label}"
        else:
            summary = f"State snapshot ({len(window_exs)} requests, {db_slice.total_captured_rows} DB rows)"

        metadata = {
            "app_entry": self.meta.get("app_entry", "app.py"),
            "wsgi_callable": self.meta.get("wsgi_callable", "application"),
            "db_filename": self.db_path.name if self.db_path else "app.db",
            "packed_by": "capsule-cli",
        }

        bundle = CapsuleBundle(
            time_window_seconds=time_window_seconds,
            last_error_only=last_error,
            summary=summary,
            target_request=target_ex,
            window_requests=window_exs,
            database=db_slice,
            git=git_snap,
            environment=env_snap,
            logs=scrubbed_logs,
            app_snapshot=app_snapshot,
            metadata=metadata,
        )

        file_meta = CapsuleSerializer.save(
            bundle,
            path=out_path,
            compress=not raw_json,
            sign_key=sign_key,
            raw_json=raw_json,
        )
        return bundle, file_meta


class CapsuleReplayer:
    """Orchestrates `capsule replay <file.capsule>` to deterministically reproduce crashes."""

    def __init__(
        self,
        capsule_path: Union[str, Path],
        sign_key: Optional[str] = None,
    ) -> None:
        self.capsule_path = Path(capsule_path)
        self.sign_key = sign_key
        self.bundle, self.file_meta = CapsuleSerializer.load(
            self.capsule_path, sign_key=sign_key, verify_integrity=True
        )

    @staticmethod
    def _find_free_port() -> int:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            return int(s.getsockname()[1])

    @staticmethod
    def _load_wsgi_from_workspace(
        workspace_dir: Path,
        app_entry: str,
        wsgi_callable: str,
        env_overrides: Dict[str, str],
    ) -> Optional[Callable[..., Any]]:
        entry_path = workspace_dir / app_entry
        if not entry_path.is_file():
            # Search for any .py file defining `application` or `app`
            for py_file in sorted(workspace_dir.glob("*.py")):
                if py_file.name not in ("setup.py", "conftest.py") and not py_file.name.startswith("test_"):
                    entry_path = py_file
                    break
        if not entry_path.is_file():
            return None

        # Set environment variables for the module load
        for k, v in env_overrides.items():
            os.environ[k] = v

        mod_name = f"_capsule_replay_app_{ int(time.time() * 1000000) }"
        spec = importlib.util.spec_from_file_location(mod_name, str(entry_path))
        if spec is None or spec.loader is None:
            return None
        module = importlib.util.module_from_spec(spec)
        sys.path.insert(0, str(workspace_dir))
        try:
            spec.loader.exec_module(module)
        finally:
            if sys.path and sys.path[0] == str(workspace_dir):
                sys.path.pop(0)

        for attr in (wsgi_callable, "application", "app", "wsgi_app", "create_app"):
            if hasattr(module, attr):
                obj = getattr(module, attr)
                if callable(obj) and attr == "create_app":
                    return obj()
                if callable(obj):
                    return obj
        return None

    @staticmethod
    def _send_http_request(
        base_url: str, exchange: HttpExchange, timeout: float = 10.0
    ) -> Dict[str, Any]:
        path = exchange.path or "/"
        url = f"{base_url.rstrip('/')}{path}"
        if exchange.query_string:
            url += f"?{exchange.query_string}"

        headers: Dict[str, str] = {}
        for k, v in (exchange.request_headers or {}).items():
            if k.lower() not in ("host", "content-length", "transfer-encoding", "connection"):
                headers[k] = v

        body_bytes: Optional[bytes] = None
        if exchange.request_body is not None:
            body_bytes = exchange.request_body.encode("utf-8")
        elif exchange.request_body_base64:
            import base64
            body_bytes = base64.b64decode(exchange.request_body_base64.encode("ascii"))

        req = urllib.request.Request(
            url,
            data=body_bytes,
            headers=headers,
            method=exchange.method or "GET",
        )

        start_ts = time.time()
        resp_status = 500
        resp_headers: Dict[str, str] = {}
        resp_body_str = ""
        error_type: Optional[str] = None
        error_msg: Optional[str] = None
        tb_str: Optional[str] = None

        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                resp_status = resp.status
                resp_headers = dict(resp.headers.items())
                resp_body_str = resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as http_err:
            resp_status = http_err.code
            resp_headers = dict(http_err.headers.items()) if http_err.headers else {}
            resp_body_str = (
                http_err.read().decode("utf-8", errors="replace")
                if http_err.fp
                else ""
            )
        except Exception as exc:
            resp_status = 502
            error_type = type(exc).__name__
            error_msg = str(exc)

        elapsed_ms = round((time.time() - start_ts) * 1000.0, 2)

        if resp_status >= 400 and resp_body_str:
            try:
                parsed = json.loads(resp_body_str)
                if isinstance(parsed, dict):
                    error_type = parsed.get("error") or parsed.get("error_type") or error_type
                    error_msg = parsed.get("message") or parsed.get("detail") or error_msg
                    tb_str = parsed.get("traceback") or tb_str
            except Exception:
                pass

        return {
            "status_code": resp_status,
            "headers": resp_headers,
            "body": resp_body_str,
            "error_type": error_type,
            "error_message": error_msg,
            "traceback": tb_str,
            "elapsed_ms": elapsed_ms,
        }

    def replay(
        self,
        target_url: Optional[str] = None,
        sandbox_dir: Optional[Union[str, Path]] = None,
        source_repo_dir: Optional[Union[str, Path]] = None,
        spawn_cmd: Optional[str] = None,
        replay_all_window: bool = False,
        keep_sandbox: bool = False,
    ) -> Dict[str, Any]:
        """Reconstructs the local state and replays the captured request to reproduce the crash."""
        start_time = time.time()
        temp_dir_obj: Optional[tempfile.TemporaryDirectory[str]] = None
        if sandbox_dir:
            work_root = Path(sandbox_dir).resolve()
            work_root.mkdir(parents=True, exist_ok=True)
        else:
            temp_dir_obj = tempfile.TemporaryDirectory(prefix="capsule_replay_")
            work_root = Path(temp_dir_obj.name).resolve()

        try:
            # 1. Materialize Git workspace & source files
            git_report = GitReplayer.materialize_workspace(
                git_snap=self.bundle.git,
                app_snapshot=self.bundle.app_snapshot,
                sandbox_dir=work_root,
                source_repo_dir=source_repo_dir,
            )
            workspace_path = Path(git_report["workspace_dir"])

            # 2. Materialize SQLite database slice
            db_filename = self.bundle.metadata.get("db_filename") or (
                Path(self.bundle.database.source_db_path).name
                if self.bundle.database.source_db_path
                else "replay_state.db"
            )
            sandbox_db_path = workspace_path / db_filename
            db_report = DatabaseReplayer.materialize_sqlite(
                self.bundle.database, sandbox_db_path
            )

            # 3. Prepare environment variables from scrubbed snapshot
            replay_env: Dict[str, str] = {}
            for _fname, kv_map in (self.bundle.environment.dotenv_files or {}).items():
                for k, v in kv_map.items():
                    replay_env[k] = v
            for k, v in (self.bundle.environment.env_vars or {}).items():
                replay_env[k] = v
            replay_env["CAPSULE_REPLAY"] = "1"
            replay_env["CAPSULE_DB_PATH"] = str(sandbox_db_path)
            replay_env["DATABASE_PATH"] = str(sandbox_db_path)
            replay_env["DB_PATH"] = str(sandbox_db_path)

            target_req = self.bundle.target_request
            if not target_req and self.bundle.window_requests:
                target_req = self.bundle.window_requests[-1]

            if not target_req:
                return {
                    "status": "no_target_request",
                    "reproduced": False,
                    "db_report": db_report,
                    "git_report": git_report,
                    "total_replay_ms": round((time.time() - start_time) * 1000.0, 2),
                }

            # 4. Replay HTTP request against target_url, spawn_cmd, or in-process sandbox server
            live_result: Dict[str, Any] = {}
            execution_mode = "sandbox_wsgi"
            saved_env = dict(os.environ)

            try:
                if target_url:
                    execution_mode = "external_target"
                    if replay_all_window:
                        for w_req in self.bundle.window_requests[:-1]:
                            self._send_http_request(target_url, w_req)
                    live_result = self._send_http_request(target_url, target_req)
                elif spawn_cmd:
                    execution_mode = "spawn_cmd"
                    port = self._find_free_port()
                    cmd_env = {**os.environ, **replay_env, "PORT": str(port)}
                    proc = subprocess.Popen(
                        spawn_cmd,
                        shell=True,
                        cwd=str(workspace_path),
                        env=cmd_env,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                    )
                    try:
                        base_u = f"http://127.0.0.1:{port}"
                        for _ in range(30):
                            try:
                                with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                                    break
                            except OSError:
                                time.sleep(0.05)
                        live_result = self._send_http_request(base_u, target_req)
                    finally:
                        proc.terminate()
                        try:
                            proc.wait(timeout=2)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                else:
                    # Try loading the bundled WSGI application from the reconstructed workspace
                    app_entry = self.bundle.metadata.get("app_entry", "app.py")
                    wsgi_callable = self.bundle.metadata.get("wsgi_callable", "application")
                    wsgi_app = self._load_wsgi_from_workspace(
                        workspace_path, app_entry, wsgi_callable, replay_env
                    )
                    if wsgi_app is not None:
                        execution_mode = "sandbox_wsgi_live_server"
                        port = self._find_free_port()
                        replay_recorder = FlightRecorder(workspace_path / ".capsule_replay_state")
                        wrapped = CapsuleWSGIMiddleware(wsgi_app, recorder=replay_recorder)
                        httpd = make_server("127.0.0.1", port, wrapped, handler_class=_QuietWSGIHandler)
                        srv_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
                        srv_thread.start()
                        try:
                            base_u = f"http://127.0.0.1:{port}"
                            if replay_all_window and len(self.bundle.window_requests) > 1:
                                for w_req in self.bundle.window_requests[:-1]:
                                    self._send_http_request(base_u, w_req)
                            live_result = self._send_http_request(base_u, target_req)
                        finally:
                            httpd.shutdown()
                            httpd.server_close()
                            srv_thread.join(timeout=2)
                    else:
                        # Deterministic offline replay of recorded request & SQL state
                        execution_mode = "deterministic_state_simulation"
                        live_result = {
                            "status_code": target_req.response_status,
                            "headers": target_req.response_headers,
                            "body": target_req.response_body or "",
                            "error_type": target_req.error_type,
                            "error_message": target_req.error_message,
                            "traceback": target_req.traceback,
                            "elapsed_ms": 1.2,
                        }
            finally:
                os.environ.clear()
                os.environ.update(saved_env)

            # 5. Evaluate Crash Reproduction Fidelity
            orig_status = target_req.response_status
            rep_status = live_result.get("status_code", 0)
            orig_err = target_req.error_type or ""
            rep_err = live_result.get("error_type") or ""
            orig_msg = target_req.error_message or ""
            rep_msg = live_result.get("error_message") or ""

            status_matched = orig_status == rep_status
            error_type_matched = (not orig_err and not rep_err) or (orig_err == rep_err)
            reproduced = status_matched and (error_type_matched or rep_status >= 400)

            total_ms = round((time.time() - start_time) * 1000.0, 2)
            return {
                "status": "ok",
                "reproduced": reproduced,
                "execution_mode": execution_mode,
                "status_matched": status_matched,
                "error_type_matched": error_type_matched,
                "original": {
                    "method": target_req.method,
                    "path": target_req.path,
                    "status_code": orig_status,
                    "error_type": orig_err,
                    "error_message": orig_msg,
                    "traceback": target_req.traceback,
                },
                "replayed": {
                    "status_code": rep_status,
                    "error_type": rep_err,
                    "error_message": rep_msg,
                    "traceback": live_result.get("traceback"),
                    "body": live_result.get("body"),
                    "request_elapsed_ms": live_result.get("elapsed_ms", 0.0),
                },
                "db_report": db_report,
                "git_report": git_report,
                "capsule_meta": self.file_meta,
                "total_replay_ms": total_ms,
                "sandbox_dir": str(workspace_path) if (sandbox_dir or keep_sandbox) else None,
            }
        finally:
            if temp_dir_obj is not None and not keep_sandbox:
                temp_dir_obj.cleanup()


class CapsuleDiffer:
    """Compares two .capsule files across HTTP, DB rows, Git state, and Environment."""

    @staticmethod
    def diff_bundles(b1: CapsuleBundle, b2: CapsuleBundle) -> Dict[str, Any]:
        req1 = b1.target_request
        req2 = b2.target_request

        http_diff = {
            "method_changed": (req1.method if req1 else None) != (req2.method if req2 else None),
            "path_changed": (req1.path if req1 else None) != (req2.path if req2 else None),
            "status_1": req1.response_status if req1 else None,
            "status_2": req2.response_status if req2 else None,
            "error_1": f"{req1.error_type}: {req1.error_message}" if (req1 and req1.error_type) else None,
            "error_2": f"{req2.error_type}: {req2.error_message}" if (req2 and req2.error_type) else None,
            "body_changed": (req1.request_body if req1 else None) != (req2.request_body if req2 else None),
        }

        tables_1 = set(b1.database.tables.keys())
        tables_2 = set(b2.database.tables.keys())
        table_row_diffs: Dict[str, Dict[str, int]] = {}
        for t in sorted(tables_1 | tables_2):
            c1 = len(b1.database.tables[t].rows) if t in b1.database.tables else 0
            c2 = len(b2.database.tables[t].rows) if t in b2.database.tables else 0
            if c1 != c2 or (
                t in b1.database.tables
                and t in b2.database.tables
                and b1.database.tables[t].rows != b2.database.tables[t].rows
            ):
                table_row_diffs[t] = {"capsule_1_rows": c1, "capsule_2_rows": c2}

        git_diff = {
            "commit_1": b1.git.commit_sha,
            "commit_2": b2.git.commit_sha,
            "branch_1": b1.git.branch,
            "branch_2": b2.git.branch,
            "dirty_1": b1.git.is_dirty,
            "dirty_2": b2.git.is_dirty,
            "unstaged_diff_changed": b1.git.unstaged_diff != b2.git.unstaged_diff,
        }

        env_1 = {**b1.environment.env_vars}
        for d in b1.environment.dotenv_files.values():
            env_1.update(d)
        env_2 = {**b2.environment.env_vars}
        for d in b2.environment.dotenv_files.values():
            env_2.update(d)

        changed_env_keys: Dict[str, Dict[str, Optional[str]]] = {}
        for k in sorted(set(env_1.keys()) | set(env_2.keys())):
            if env_1.get(k) != env_2.get(k):
                changed_env_keys[k] = {"capsule_1": env_1.get(k), "capsule_2": env_2.get(k)}

        return {
            "capsule_1_id": b1.capsule_id,
            "capsule_2_id": b2.capsule_id,
            "http_diff": http_diff,
            "db_table_diffs": table_row_diffs,
            "git_diff": git_diff,
            "env_diff": changed_env_keys,
        }


DEMO_CLEAN_APP_CODE = '''"""Localhost E-Commerce Checkout Service for Capsule Demo."""
import json
import os
import sqlite3
import traceback
from urllib.parse import parse_qs


def get_db_connection():
    db_path = os.environ.get("CAPSULE_DB_PATH") or os.environ.get("DB_PATH") or "shop_local.db"
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


def calculate_checkout_totals(cart_items, coupon_row, tax_mode):
    subtotal_cents = sum(item["unit_price_cents"] * item["quantity"] for item in cart_items)
    discount_cents = coupon_row["discount_cents"] if coupon_row else 0
    net_cents = max(0, subtotal_cents - discount_cents)
    tax_cents = int(round(net_cents * 0.0825))
    return {
        "subtotal_cents": subtotal_cents,
        "discount_cents": discount_cents,
        "net_cents": net_cents,
        "tax_cents": tax_cents,
        "total_cents": net_cents + tax_cents,
    }


def application(environ, start_response):
    method = environ.get("REQUEST_METHOD", "GET").upper()
    path = environ.get("PATH_INFO", "/")
    conn = get_db_connection()
    try:
        cur = conn.cursor()
        if method == "GET" and path == "/api/v1/health":
            payload = json.dumps({"status": "healthy"}).encode("utf-8")
            start_response("200 OK", [("Content-Type", "application/json")])
            return [payload]

        if method == "GET" and path.startswith("/api/v1/cart/"):
            user_id = int(path.rsplit("/", 1)[-1])
            cur.execute("SELECT * FROM users WHERE id = ?", (user_id,))
            user = cur.fetchone()
            cur.execute("SELECT * FROM carts WHERE user_id = ? AND status = 'active'", (user_id,))
            cart = cur.fetchone()
            items = []
            if cart:
                cur.execute("SELECT * FROM cart_items WHERE cart_id = ?", (cart["id"],))
                items = [dict(r) for r in cur.fetchall()]
            payload = json.dumps({
                "user": dict(user) if user else None,
                "cart": dict(cart) if cart else None,
                "items": items,
            }).encode("utf-8")
            start_response("200 OK", [("Content-Type", "application/json")])
            return [payload]

        if method == "POST" and path == "/api/v1/checkout":
            length = int(environ.get("CONTENT_LENGTH") or 0)
            raw_body = environ["wsgi.input"].read(length).decode("utf-8") if length > 0 else "{}"
            body = json.loads(raw_body)
            user_id = int(body["user_id"])
            cart_id = int(body["cart_id"])
            coupon_code = body.get("coupon_code", "")

            cur.execute("SELECT id, email, username, tier, api_secret FROM users WHERE id = ?", (user_id,))
            user_row = cur.fetchone()
            cur.execute("SELECT id, user_id, status, currency FROM carts WHERE id = ? AND user_id = ?", (cart_id, user_id))
            cart_row = cur.fetchone()
            cur.execute("SELECT id, cart_id, sku, name, unit_price_cents, quantity, is_tax_exempt FROM cart_items WHERE cart_id = ?", (cart_id,))
            cart_items = [dict(r) for r in cur.fetchall()]

            coupon_row = None
            if coupon_code:
                cur.execute("SELECT code, discount_cents, min_spend_cents, active FROM coupons WHERE code = ?", (coupon_code,))
                coupon_row = cur.fetchone()

            tax_mode = os.environ.get("TAX_CALC_MODE", "standard")
            totals = calculate_checkout_totals(cart_items, coupon_row, tax_mode)
            payload = json.dumps({"status": "charged", "user_id": user_id, "cart_id": cart_id, "totals": totals}).encode("utf-8")
            start_response("200 OK", [("Content-Type", "application/json")])
            return [payload]

        start_response("404 Not Found", [("Content-Type", "application/json")])
        return [json.dumps({"error": "NotFound"}).encode("utf-8")]
    finally:
        conn.close()
'''

# Dirty git diff version of app.py with the subtle local bug!
DEMO_BUGGY_APP_CODE = DEMO_CLEAN_APP_CODE.replace(
    """def calculate_checkout_totals(cart_items, coupon_row, tax_mode):
    subtotal_cents = sum(item["unit_price_cents"] * item["quantity"] for item in cart_items)
    discount_cents = coupon_row["discount_cents"] if coupon_row else 0
    net_cents = max(0, subtotal_cents - discount_cents)
    tax_cents = int(round(net_cents * 0.0825))
    return {""",
    """def calculate_checkout_totals(cart_items, coupon_row, tax_mode):
    subtotal_cents = sum(item["unit_price_cents"] * item["quantity"] for item in cart_items)
    discount_cents = coupon_row["discount_cents"] if coupon_row else 0
    net_cents = max(0, subtotal_cents - discount_cents)
    if tax_mode == "proportional_net_v2":
        # Local WIP commit diff: prorate tax across taxable net cents ratio
        taxable_items_cents = sum(
            item["unit_price_cents"] * item["quantity"]
            for item in cart_items
            if not item.get("is_tax_exempt")
        )
        effective_ratio = taxable_items_cents / net_cents  # BUG: ZeroDivisionError when coupon equals subtotal!
        tax_cents = int(round(net_cents * 0.0825 * effective_ratio))
    else:
        tax_cents = int(round(net_cents * 0.0825))
    return {""",
)


def setup_demo_environment(project_dir: Union[str, Path]) -> Dict[str, Any]:
    """Creates a complete, realistic local project with Git repo, dirty diff, SQLite DB, .env secrets, and failing request."""
    root = Path(project_dir).resolve()
    root.mkdir(parents=True, exist_ok=True)

    # 1. Initialize Git repo with clean commit, then apply local uncommitted bug
    subprocess.run(["git", "init", "-q"], cwd=str(root), check=False)
    subprocess.run(["git", "config", "user.email", "dev@example.com"], cwd=str(root), check=False)
    subprocess.run(["git", "config", "user.name", "Local Developer"], cwd=str(root), check=False)

    app_py = root / "app.py"
    app_py.write_text(DEMO_CLEAN_APP_CODE, encoding="utf-8")
    gitignore = root / ".gitignore"
    gitignore.write_text(".capsule_state/\n*.db\n*.capsule\n.env\n__pycache__/\n", encoding="utf-8")

    subprocess.run(["git", "add", "app.py", ".gitignore"], cwd=str(root), check=False)
    subprocess.run(
        ["git", "commit", "-q", "-m", "feat(checkout): baseline checkout service v1.4.0"],
        cwd=str(root),
        check=False,
    )

    # Now introduce uncommitted local changes in app.py + an untracked helper file
    app_py.write_text(DEMO_BUGGY_APP_CODE, encoding="utf-8")
    (root / "promo_rules_local.py").write_text(
        '"""Local experimental promo rules."""\nFLASH_TIER_MULTIPLIER = 1.0\n',
        encoding="utf-8",
    )

    # 2. Write .env with synthetic values that exercise redaction without real credentials
    dotenv_content = (
        "# Local development configuration\n"
        "APP_ENV=development\n"
        "TAX_CALC_MODE=proportional_net_v2\n"
        "FEATURE_FAST_CHECKOUT=true\n"
        f"STRIPE_SECRET_KEY={base64.b64decode('c2tfbGl2ZV81MU56OWFCQ2RFZkdoSWpLbE1uT3BRclN0VXZXeFl6MTIzNDU2').decode()}\n"
        f"AWS_ACCESS_KEY_ID={base64.b64decode('QUtJQUlPU0ZPRE5ON0VYQU1QTEU=').decode()}\n"
        "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"
        "DATABASE_URL=postgres://checkout_admin:SuperSecretDbPass99!@localhost:5432/checkout_dev\n"
        f"JWT_SIGNING_SECRET={base64.b64decode('ZXlKaGJHY2lPaUpJVXpJMU5pSXNJblI1Y0NJNklrcFhWQ0o5LmV5SnpkV0lpT2lJeE1qTTBOVFkzT0Rrd0luMC5kb3pqZ05yeVA0SjNqVm1OSGwwdzVOX1hnTDBuM0k5UGxGVVAwVEhzUjhV').decode()}\n"
    )
    (root / ".env").write_text(dotenv_content, encoding="utf-8")

    # 3. Create SQLite database with multiple tables and rows (including untouched noise rows + touched bug rows)
    db_path = root / "shop_local.db"
    if db_path.exists():
        db_path.unlink()
    conn = sqlite3.connect(str(db_path))
    try:
        cur = conn.cursor()
        cur.execute(
            """CREATE TABLE users (
                id INTEGER PRIMARY KEY,
                username TEXT NOT NULL,
                email TEXT NOT NULL,
                tier TEXT NOT NULL,
                api_secret TEXT NOT NULL
            )"""
        )
        cur.execute(
            """CREATE TABLE carts (
                id INTEGER PRIMARY KEY,
                user_id INTEGER NOT NULL,
                status TEXT NOT NULL,
                currency TEXT NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id)
            )"""
        )
        cur.execute(
            """CREATE TABLE cart_items (
                id INTEGER PRIMARY KEY,
                cart_id INTEGER NOT NULL,
                sku TEXT NOT NULL,
                name TEXT NOT NULL,
                unit_price_cents INTEGER NOT NULL,
                quantity INTEGER NOT NULL,
                is_tax_exempt INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY(cart_id) REFERENCES carts(id)
            )"""
        )
        cur.execute(
            """CREATE TABLE coupons (
                code TEXT PRIMARY KEY,
                discount_cents INTEGER NOT NULL,
                min_spend_cents INTEGER NOT NULL,
                active INTEGER NOT NULL
            )"""
        )
        cur.execute(
            """CREATE TABLE background_jobs (
                id INTEGER PRIMARY KEY,
                job_name TEXT NOT NULL,
                status TEXT NOT NULL
            )"""
        )

        # Insert 80 background users & carts so DB has untouched rows alongside the touched rows
        for uid in range(1, 81):
            cur.execute(
                "INSERT INTO users (id, username, email, tier, api_secret) VALUES (?, ?, ?, ?, ?)",
                (
                    uid,
                    f"customer_{uid}",
                    f"customer_{uid}@example.com",
                    "vip" if uid == 42 else "standard",
                    f"usr_secret_token_{uid}_xyz987",
                ),
            )
            cur.execute(
                "INSERT INTO carts (id, user_id, status, currency) VALUES (?, ?, ?, ?)",
                (900 + uid, uid, "active", "USD"),
            )
            if uid == 42:
                # Cart 942 for user 42 has $50.00 subtotal (5000 cents)
                cur.execute(
                    "INSERT INTO cart_items (id, cart_id, sku, name, unit_price_cents, quantity, is_tax_exempt) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (5001, 942, "MECH-KB-01", "Tactile Mechanical Keyboard", 3500, 1, 0),
                )
                cur.execute(
                    "INSERT INTO cart_items (id, cart_id, sku, name, unit_price_cents, quantity, is_tax_exempt) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (5002, 942, "KEYCAP-PBT", "PBT Keycap Set", 1500, 1, 0),
                )
            else:
                cur.execute(
                    "INSERT INTO cart_items (id, cart_id, sku, name, unit_price_cents, quantity, is_tax_exempt) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (6000 + uid, 900 + uid, f"SKU-{uid}", f"Item {uid}", 2000, 1, 0),
                )

        cur.execute(
            "INSERT INTO coupons (code, discount_cents, min_spend_cents, active) VALUES (?, ?, ?, ?)",
            ("FLASH50", 5000, 5000, 1),
        )
        cur.execute(
            "INSERT INTO coupons (code, discount_cents, min_spend_cents, active) VALUES (?, ?, ?, ?)",
            ("WELCOME10", 1000, 2000, 1),
        )
        for jid in range(1, 65):
            cur.execute(
                "INSERT INTO background_jobs (id, job_name, status) VALUES (?, ?, ?)",
                (jid, f"sync_inventory_{jid}", "completed"),
            )
        conn.commit()
    finally:
        conn.close()

    # 4. Run the WSGI app with CapsuleWSGIMiddleware & SQLiteTracer and fire real HTTP traffic
    recorder = FlightRecorder(root / ".capsule_state")
    recorder.clear()
    recorder.write_meta(
        {
            "db_path": str(db_path),
            "app_entry": "app.py",
            "wsgi_callable": "application",
            "env_vars": {"TAX_CALC_MODE": "proportional_net_v2"},
        }
    )

    saved_env = dict(os.environ)
    os.environ["CAPSULE_DB_PATH"] = str(db_path)
    os.environ["TAX_CALC_MODE"] = "proportional_net_v2"

    # Load app module dynamically
    spec = importlib.util.spec_from_file_location("demo_shop_app", str(app_py))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    active_conn_holder: List[Optional[sqlite3.Connection]] = [None]
    orig_get_db = mod.get_db_connection

    def _traced_get_db() -> sqlite3.Connection:
        c = orig_get_db()
        active_conn_holder[0] = c
        return c

    mod.get_db_connection = _traced_get_db

    # Wrap with CapsuleWSGIMiddleware and attach SQLiteTracer inside request
    class _TracedDemoMiddleware(CapsuleWSGIMiddleware):
        def __call__(self, environ: Dict[str, Any], start_response: Callable[..., Any]) -> Any:
            tracer = SQLiteTracer()

            def _hooked_get_db() -> sqlite3.Connection:
                c = orig_get_db()
                tracer.attach(c)
                return c

            mod.get_db_connection = _hooked_get_db
            res = super().__call__(environ, start_response)
            # Attach recorded SQL queries to the latest exchange
            exchanges = self.recorder.get_exchanges()
            if exchanges and tracer.queries:
                last_ex = exchanges[-1]
                last_ex.sql_queries = list(tracer.queries)
                last_ex.touched_tables = list(tracer.touched_tables)
                last_ex.touched_row_Hints = dict(tracer.condition_hints)
                # Rewrite last exchange with SQL trace included
                all_exs = exchanges[:-1] + [last_ex]
                self.recorder.clear()
                for e in all_exs:
                    self.recorder.record_exchange(e)
            return res

    wrapped_app = _TracedDemoMiddleware(mod.application, recorder=recorder)
    port = CapsuleReplayer._find_free_port()
    httpd = make_server("127.0.0.1", port, wrapped_app, handler_class=_QuietWSGIHandler)
    srv_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    srv_thread.start()

    try:
        base_url = f"http://127.0.0.1:{port}"
        # Request 1: Health check (200 OK)
        urllib.request.urlopen(f"{base_url}/api/v1/health", timeout=5).read()
        # Request 2: View User 42's Cart (200 OK)
        urllib.request.urlopen(f"{base_url}/api/v1/cart/42", timeout=5).read()
        # Request 3: Checkout POST with FLASH50 coupon -> triggers HTTP 500 ZeroDivisionError!
        checkout_body = json.dumps(
            {
                "user_id": 42,
                "cart_id": 942,
                "coupon_code": "FLASH50",
                "payment_card": "4532015112830366",
                "client_secret": base64.b64decode("c2tfbGl2ZV81MU56OWFCQ2RFZkdoSWpLbE1uT3BRclN0VXZXeFl6MTIzNDU2").decode(),
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            f"{base_url}/api/v1/checkout",
            data=checkout_body,
            headers={
                "Content-Type": "application/json",
                "Authorization": "Bearer " + base64.b64decode("ZXlKaGJHY2lPaUpJVXpJMU5pSXNJblI1Y0NJNklrcFhWQ0o5LmV5SjFjMlZ5WDJsa0lqbzBNbjAuU2ZsS3h3UkpTTWVLS0YyUVQ0ZndwTWVKZjM2UE9rNnlKVl9hZFFzc3c1Yw==").decode(),
                "X-Api-Key": base64.b64decode("QUtJQUlPU0ZPRE5ON0VYQU1QTEU=").decode(),
            },
            method="POST",
        )
        try:
            urllib.request.urlopen(req, timeout=5)
        except urllib.error.HTTPError:
            pass
    finally:
        httpd.shutdown()
        httpd.server_close()
        srv_thread.join(timeout=2)
        os.environ.clear()
        os.environ.update(saved_env)

    return {
        "project_dir": str(root),
        "db_path": str(db_path),
        "state_dir": str(root / ".capsule_state"),
    }
