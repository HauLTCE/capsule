"""Flight Recorder, WSGI/HTTP middleware, and reverse proxy for Capsule."""

from __future__ import annotations

import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
from pathlib import Path
import sqlite3
import threading
import time
import traceback
from typing import Any, Callable, Dict, List, Optional, Tuple, Union
import urllib.error
from urllib.parse import parse_qs, urlsplit
import urllib.request

from .db_tracer import SQLiteTracer
from .models import HttpExchange


class FlightRecorder:
    """Manages a rolling local buffer of HTTP requests, SQL queries, and application logs."""

    DEFAULT_STATE_DIR = ".capsule_state"
    EXCHANGES_FILE = "flight_log.jsonl"
    LOGS_FILE = "app_logs.jsonl"
    META_FILE = "recorder_meta.json"

    def __init__(
        self,
        state_dir: Union[str, Path] = DEFAULT_STATE_DIR,
        max_entries: int = 500,
    ) -> None:
        self.state_dir = Path(state_dir)
        self.max_entries = max_entries
        self._lock = threading.Lock()
        self.state_dir.mkdir(parents=True, exist_ok=True)

    @property
    def exchanges_path(self) -> Path:
        return self.state_dir / self.EXCHANGES_FILE

    @property
    def logs_path(self) -> Path:
        return self.state_dir / self.LOGS_FILE

    @property
    def meta_path(self) -> Path:
        return self.state_dir / self.META_FILE

    def record_exchange(self, exchange: HttpExchange) -> None:
        """Appends a captured HttpExchange to the flight log ring buffer."""
        line = json.dumps(exchange.to_dict(), sort_keys=True)
        with self._lock:
            self.state_dir.mkdir(parents=True, exist_ok=True)
            with self.exchanges_path.open("a", encoding="utf-8") as f:
                f.write(line + "\n")
            self._prune_file_unlocked(self.exchanges_path)

    def record_log(
        self,
        message: str,
        level: str = "INFO",
        logger_name: str = "app",
        request_id: Optional[str] = None,
        extra: Optional[Dict[str, Any]] = None,
        timestamp: Optional[float] = None,
    ) -> None:
        """Appends a structured log line to the rolling log buffer."""
        entry = {
            "timestamp": timestamp if timestamp is not None else time.time(),
            "level": level.upper(),
            "logger": logger_name,
            "message": message,
            "request_id": request_id,
            "extra": extra or {},
        }
        line = json.dumps(entry, sort_keys=True)
        with self._lock:
            self.state_dir.mkdir(parents=True, exist_ok=True)
            with self.logs_path.open("a", encoding="utf-8") as f:
                f.write(line + "\n")
            self._prune_file_unlocked(self.logs_path)

    def write_meta(self, meta: Dict[str, Any]) -> None:
        """Writes project/runtime metadata (e.g. db_path, app_entry, target_url) for pack/replay."""
        with self._lock:
            self.state_dir.mkdir(parents=True, exist_ok=True)
            existing: Dict[str, Any] = {}
            if self.meta_path.exists():
                try:
                    existing = json.loads(self.meta_path.read_text(encoding="utf-8"))
                except Exception:
                    existing = {}
            existing.update(meta)
            self.meta_path.write_text(json.dumps(existing, indent=2), encoding="utf-8")

    def read_meta(self) -> Dict[str, Any]:
        if not self.meta_path.exists():
            return {}
        try:
            return json.loads(self.meta_path.read_text(encoding="utf-8"))
        except Exception:
            return {}

    def _prune_file_unlocked(self, file_path: Path) -> None:
        if not file_path.exists():
            return
        try:
            lines = file_path.read_text(encoding="utf-8").splitlines()
            if len(lines) > self.max_entries:
                kept = lines[-self.max_entries :]
                file_path.write_text("\n".join(kept) + "\n", encoding="utf-8")
        except Exception:
            pass

    def get_exchanges(
        self,
        time_window_seconds: Optional[float] = None,
        reference_time: Optional[float] = None,
    ) -> List[HttpExchange]:
        """Reads recorded HTTP exchanges, optionally filtered to the last `time_window_seconds`."""
        if not self.exchanges_path.exists():
            return []
        ref_now = reference_time if reference_time is not None else time.time()
        cutoff = (
            ref_now - float(time_window_seconds)
            if time_window_seconds is not None and time_window_seconds > 0
            else 0.0
        )

        results: List[HttpExchange] = []
        for raw_line in self.exchanges_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
                ex = HttpExchange.from_dict(data)
                if ex.timestamp >= cutoff:
                    results.append(ex)
            except Exception:
                continue
        return results

    def select_target_exchange(
        self,
        time_window_seconds: Optional[float] = 30.0,
        last_error: bool = True,
        reference_time: Optional[float] = None,
        request_id: Optional[str] = None,
        status_code: Optional[int] = None,
    ) -> Tuple[Optional[HttpExchange], List[HttpExchange]]:
        """Selects the target exchange (e.g. most recent error) and all exchanges in the time window."""
        window_exchanges = self.get_exchanges(
            time_window_seconds=time_window_seconds, reference_time=reference_time
        )
        # If none in strict window, check if there are any recorded exchanges at all as fallback if window was too tight
        if not window_exchanges:
            all_exchanges = self.get_exchanges(time_window_seconds=None)
            if not all_exchanges:
                return None, []
            # Anchor window relative to the most recent recorded event if the user ran `pack` slightly after
            latest_ts = max(e.timestamp for e in all_exchanges)
            if time_window_seconds is not None and time_window_seconds > 0:
                cutoff = latest_ts - float(time_window_seconds)
                window_exchanges = [e for e in all_exchanges if e.timestamp >= cutoff]
            else:
                window_exchanges = all_exchanges

        if request_id:
            for e in reversed(window_exchanges):
                if e.request_id == request_id or e.request_id.startswith(request_id):
                    return e, window_exchanges
        if status_code is not None:
            matched = [e for e in window_exchanges if e.response_status == status_code]
            if matched:
                return matched[-1], window_exchanges
        if last_error:
            errors = [e for e in window_exchanges if e.is_error]
            if errors:
                return errors[-1], window_exchanges
        return (window_exchanges[-1] if window_exchanges else None), window_exchanges

    def get_logs(
        self,
        time_window_seconds: Optional[float] = None,
        reference_time: Optional[float] = None,
    ) -> List[Dict[str, Any]]:
        """Reads recorded application logs within the time window."""
        if not self.logs_path.exists():
            return []
        ref_now = reference_time if reference_time is not None else time.time()
        cutoff = (
            ref_now - float(time_window_seconds)
            if time_window_seconds is not None and time_window_seconds > 0
            else 0.0
        )
        logs: List[Dict[str, Any]] = []
        for raw_line in self.logs_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
                if float(entry.get("timestamp", 0.0)) >= cutoff:
                    logs.append(entry)
            except Exception:
                continue
        return logs

    def clear(self) -> None:
        """Clears all recorded exchanges and logs."""
        with self._lock:
            if self.exchanges_path.exists():
                self.exchanges_path.unlink()
            if self.logs_path.exists():
                self.logs_path.unlink()


class CapsuleWSGIMiddleware:
    """Drop-in WSGI middleware that records HTTP requests, SQLite queries, and unhandled exceptions."""

    def __init__(
        self,
        wsgi_app: Callable[..., Any],
        recorder: Optional[FlightRecorder] = None,
        db_connection_getter: Optional[Callable[[], Optional[sqlite3.Connection]]] = None,
        re_raise_exceptions: bool = False,
    ) -> None:
        self.wsgi_app = wsgi_app
        self.recorder = recorder or FlightRecorder()
        self.db_connection_getter = db_connection_getter
        self.re_raise_exceptions = re_raise_exceptions

    def __call__(self, environ: Dict[str, Any], start_response: Callable[..., Any]) -> Any:
        start_ts = time.time()
        method = environ.get("REQUEST_METHOD", "GET").upper()
        path = environ.get("PATH_INFO", "/")
        query_string = environ.get("QUERY_STRING", "")
        query_params = parse_qs(query_string, keep_blank_values=True)
        content_type = environ.get("CONTENT_TYPE", "")
        client_ip = environ.get("REMOTE_ADDR", "127.0.0.1")

        # Read headers
        req_headers: Dict[str, str] = {}
        if content_type:
            req_headers["Content-Type"] = content_type
        if environ.get("CONTENT_LENGTH"):
            req_headers["Content-Length"] = str(environ["CONTENT_LENGTH"])
        for k, v in environ.items():
            if k.startswith("HTTP_"):
                header_name = k[5:].replace("_", "-").title()
                req_headers[header_name] = str(v)

        # Read request body and rewind wsgi.input
        body_bytes = b""
        try:
            content_length = int(environ.get("CONTENT_LENGTH") or 0)
        except ValueError:
            content_length = 0
        if content_length > 0 and "wsgi.input" in environ:
            body_bytes = environ["wsgi.input"].read(content_length)
            environ["wsgi.input"] = io.BytesIO(body_bytes)

        req_body_str: Optional[str] = None
        req_body_b64: Optional[str] = None
        if body_bytes:
            try:
                req_body_str = body_bytes.decode("utf-8")
            except UnicodeDecodeError:
                req_body_b64 = base64.b64encode(body_bytes).decode("ascii")

        # Attach SQLite tracer if db_connection_getter provided
        tracer = SQLiteTracer()
        conn = self.db_connection_getter() if self.db_connection_getter else None
        if conn is not None:
            tracer.attach(conn)

        captured_status = "200 OK"
        captured_headers: List[Tuple[str, str]] = []

        def _custom_start_response(
            status: str, headers: List[Tuple[str, str]], exc_info: Any = None
        ) -> Any:
            nonlocal captured_status, captured_headers
            captured_status = status
            captured_headers = list(headers)
            return start_response(status, headers, exc_info)

        resp_chunks: List[bytes] = []
        error_type: Optional[str] = None
        error_msg: Optional[str] = None
        tb_str: Optional[str] = None

        try:
            app_iter = self.wsgi_app(environ, _custom_start_response)
            for chunk in app_iter:
                if isinstance(chunk, str):
                    resp_chunks.append(chunk.encode("utf-8"))
                else:
                    resp_chunks.append(chunk)
            if hasattr(app_iter, "close"):
                app_iter.close()
        except Exception as exc:
            error_type = type(exc).__name__
            error_msg = str(exc)
            tb_str = traceback.format_exc()
            self.recorder.record_log(
                f"Unhandled exception on {method} {path}: {error_type}: {error_msg}",
                level="ERROR",
                extra={"traceback": tb_str},
            )
            captured_status = "500 Internal Server Error"
            err_payload = json.dumps(
                {
                    "error": error_type,
                    "message": error_msg,
                    "traceback": tb_str,
                    "path": path,
                }
            ).encode("utf-8")
            captured_headers = [
                ("Content-Type", "application/json"),
                ("Content-Length", str(len(err_payload))),
            ]
            resp_chunks = [err_payload]
            if self.re_raise_exceptions:
                raise
            start_response(captured_status, captured_headers)
        finally:
            if conn is not None:
                tracer.detach(conn)

        duration_ms = round((time.time() - start_ts) * 1000.0, 3)
        status_code = int(captured_status.split(" ", 1)[0])
        resp_bytes = b"".join(resp_chunks)
        resp_body_str: Optional[str] = None
        if resp_bytes:
            try:
                resp_body_str = resp_bytes.decode("utf-8")
            except UnicodeDecodeError:
                resp_body_str = None

        # If response JSON contains error/traceback from an internal handler, extract it
        if status_code >= 400 and resp_body_str and not error_type:
            try:
                parsed_err = json.loads(resp_body_str)
                if isinstance(parsed_err, dict):
                    error_type = parsed_err.get("error") or parsed_err.get("error_type")
                    error_msg = parsed_err.get("message") or parsed_err.get("detail")
                    tb_str = parsed_err.get("traceback")
            except Exception:
                pass

        host = environ.get("HTTP_HOST", "localhost")
        scheme = environ.get("wsgi.url_scheme", "http")
        full_url = f"{scheme}://{host}{path}"
        if query_string:
            full_url += f"?{query_string}"

        exchange = HttpExchange(
            timestamp=start_ts,
            duration_ms=duration_ms,
            method=method,
            url=full_url,
            path=path,
            query_string=query_string,
            query_params=query_params,
            request_headers=req_headers,
            request_body=req_body_str,
            request_body_base64=req_body_b64,
            request_content_type=content_type,
            response_status=status_code,
            response_headers=dict(captured_headers),
            response_body=resp_body_str,
            error_type=error_type,
            error_message=error_msg,
            traceback=tb_str,
            sql_queries=list(tracer.queries),
            touched_tables=list(tracer.touched_tables),
            touched_row_Hints=dict(tracer.condition_hints),
            client_ip=client_ip,
        )
        self.recorder.record_exchange(exchange)
        return resp_chunks


class CapsuleReverseProxy:
    """Zero-code localhost HTTP reverse proxy that records traffic into FlightRecorder."""

    def __init__(
        self,
        target_base_url: str,
        listen_host: str = "127.0.0.1",
        listen_port: int = 0,
        recorder: Optional[FlightRecorder] = None,
    ) -> None:
        self.target_base_url = target_base_url.rstrip("/")
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.recorder = recorder or FlightRecorder()
        self._server: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    @property
    def bound_port(self) -> int:
        if self._server:
            return int(self._server.server_address[1])
        return self.listen_port

    @property
    def proxy_url(self) -> str:
        return f"http://{self.listen_host}:{self.bound_port}"

    def start_background(self) -> str:
        """Starts the reverse proxy in a background daemon thread and returns its base URL."""
        outer = self

        class _ProxyHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                pass  # Suppress default stderr logging

            def _handle_any(self) -> None:
                start_ts = time.time()
                parsed_path = urlsplit(self.path)
                path_only = parsed_path.path or "/"
                query_str = parsed_path.query or ""
                query_params = parse_qs(query_str, keep_blank_values=True)

                req_headers = {k: v for k, v in self.headers.items()}
                content_len = int(self.headers.get("Content-Length", "0") or "0")
                req_body_bytes = self.rfile.read(content_len) if content_len > 0 else b""
                req_body_str: Optional[str] = None
                if req_body_bytes:
                    try:
                        req_body_str = req_body_bytes.decode("utf-8")
                    except UnicodeDecodeError:
                        req_body_str = None

                upstream_url = f"{outer.target_base_url}{self.path}"
                req = urllib.request.Request(
                    upstream_url,
                    data=req_body_bytes if req_body_bytes else None,
                    headers=req_headers,
                    method=self.command,
                )

                resp_status = 502
                resp_headers: Dict[str, str] = {}
                resp_bytes = b""
                error_type: Optional[str] = None
                error_msg: Optional[str] = None
                tb_str: Optional[str] = None

                try:
                    with urllib.request.urlopen(req, timeout=10) as upstream_resp:
                        resp_status = upstream_resp.status
                        resp_headers = dict(upstream_resp.headers.items())
                        resp_bytes = upstream_resp.read()
                except urllib.error.HTTPError as http_err:
                    resp_status = http_err.code
                    resp_headers = dict(http_err.headers.items()) if http_err.headers else {}
                    resp_bytes = http_err.read() if http_err.fp else b""
                except Exception as exc:
                    resp_status = 502
                    error_type = type(exc).__name__
                    error_msg = str(exc)
                    tb_str = traceback.format_exc()
                    resp_bytes = json.dumps(
                        {"error": error_type, "message": error_msg}
                    ).encode("utf-8")
                    resp_headers = {"Content-Type": "application/json"}

                resp_body_str: Optional[str] = None
                if resp_bytes:
                    try:
                        resp_body_str = resp_bytes.decode("utf-8")
                    except UnicodeDecodeError:
                        resp_body_str = None

                if resp_status >= 400 and resp_body_str and not error_type:
                    try:
                        parsed_json = json.loads(resp_body_str)
                        if isinstance(parsed_json, dict):
                            error_type = parsed_json.get("error") or parsed_json.get("error_type")
                            error_msg = parsed_json.get("message") or parsed_json.get("detail")
                            tb_str = parsed_json.get("traceback")
                    except Exception:
                        pass

                duration_ms = round((time.time() - start_ts) * 1000.0, 3)
                exchange = HttpExchange(
                    timestamp=start_ts,
                    duration_ms=duration_ms,
                    method=self.command,
                    url=upstream_url,
                    path=path_only,
                    query_string=query_str,
                    query_params=query_params,
                    request_headers=req_headers,
                    request_body=req_body_str,
                    request_content_type=self.headers.get("Content-Type", ""),
                    response_status=resp_status,
                    response_headers=resp_headers,
                    response_body=resp_body_str,
                    error_type=error_type,
                    error_message=error_msg,
                    traceback=tb_str,
                )
                outer.recorder.record_exchange(exchange)

                self.send_response(resp_status)
                for hk, hv in resp_headers.items():
                    if hk.lower() not in ("transfer-encoding", "content-length", "server", "date"):
                        self.send_header(hk, hv)
                self.send_header("Content-Length", str(len(resp_bytes)))
                self.end_headers()
                if resp_bytes:
                    self.wfile.write(resp_bytes)

            do_GET = _handle_any
            do_POST = _handle_any
            do_PUT = _handle_any
            do_DELETE = _handle_any
            do_PATCH = _handle_any
            do_HEAD = _handle_any
            do_OPTIONS = _handle_any

        self._server = ThreadingHTTPServer((self.listen_host, self.listen_port), _ProxyHandler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self.proxy_url

    def stop(self) -> None:
        if self._server:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread:
            self._thread.join(timeout=2)
            self._thread = None
