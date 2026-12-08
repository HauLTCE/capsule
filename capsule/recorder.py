"""Flight Recorder, WSGI/HTTP middleware, and reverse proxy for Capsule."""

from __future__ import annotations

import base64
import logging
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import threading
import time
import traceback
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple, Union
import urllib.error
from urllib.parse import parse_qs, urlsplit
import urllib.request

from .db_tracer import SQLiteTracer
from .models import HttpExchange

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows fallback
    fcntl = None  # type: ignore[assignment]


_logger = logging.getLogger(__name__)

_HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
        "host",
    }
)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Prevents urllib from silently following 3xx redirects inside the reverse proxy."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirectHandler())


def _chmod_private(path: Path, is_dir: bool = False) -> None:
    if os.name == "posix":
        try:
            os.chmod(path, 0o700 if is_dir else 0o600)
        except OSError:
            pass


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".capsule_tmp_", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        _chmod_private(Path(tmp_name))
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


class FlightRecorder:
    """Manages a rolling local buffer of HTTP requests, SQL queries, and application logs."""

    DEFAULT_STATE_DIR = ".capsule_state"
    EXCHANGES_FILE = "flight_log.jsonl"
    LOGS_FILE = "app_logs.jsonl"
    META_FILE = "recorder_meta.json"
    LOCK_FILE = ".recorder.lock"

    def __init__(
        self,
        state_dir: Union[str, Path] = DEFAULT_STATE_DIR,
        max_entries: int = 500,
    ) -> None:
        self.state_dir = Path(state_dir)
        self.max_entries = max(1, int(max_entries))
        self._lock = threading.Lock()
        self._write_counts: Dict[Path, int] = {}
        self.state_dir.mkdir(parents=True, exist_ok=True)
        _chmod_private(self.state_dir, is_dir=True)

    @property
    def exchanges_path(self) -> Path:
        return self.state_dir / self.EXCHANGES_FILE

    @property
    def logs_path(self) -> Path:
        return self.state_dir / self.LOGS_FILE

    @property
    def meta_path(self) -> Path:
        return self.state_dir / self.META_FILE

    @contextmanager
    def _state_lock(self) -> Iterator[None]:
        with self._lock:
            self.state_dir.mkdir(parents=True, exist_ok=True)
            if fcntl is None:
                yield
                return
            lock_path = self.state_dir / self.LOCK_FILE
            with lock_path.open("a+", encoding="utf-8") as lock_fh:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)

    def record_exchange(self, exchange: HttpExchange) -> None:
        """Appends a captured HttpExchange to the flight log ring buffer."""
        line = json.dumps(exchange.to_dict(), sort_keys=True)
        with self._state_lock():
            with self.exchanges_path.open("a", encoding="utf-8") as f:
                f.write(line + "\n")
            _chmod_private(self.exchanges_path)
            self._maybe_prune_unlocked(self.exchanges_path)

    def update_last_exchange(self, exchange: HttpExchange) -> None:
        """Replaces the most recent exchange in-place without clearing application logs."""
        line = json.dumps(exchange.to_dict(), sort_keys=True)
        with self._state_lock():
            if not self.exchanges_path.exists():
                _atomic_write_text(self.exchanges_path, line + "\n")
                return
            lines = [ln for ln in self.exchanges_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            if lines:
                lines[-1] = line
            else:
                lines = [line]
            _atomic_write_text(self.exchanges_path, "\n".join(lines) + "\n")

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
        with self._state_lock():
            with self.logs_path.open("a", encoding="utf-8") as f:
                f.write(line + "\n")
            _chmod_private(self.logs_path)
            self._maybe_prune_unlocked(self.logs_path)

    def write_meta(self, meta: Dict[str, Any]) -> None:
        """Atomically writes project/runtime metadata (e.g. db_path, app_entry, target_url)."""
        with self._state_lock():
            existing: Dict[str, Any] = {}
            if self.meta_path.exists():
                try:
                    existing = json.loads(self.meta_path.read_text(encoding="utf-8"))
                except Exception:
                    existing = {}
            existing.update(meta)
            _atomic_write_text(self.meta_path, json.dumps(existing, indent=2))

    def read_meta(self) -> Dict[str, Any]:
        with self._state_lock():
            if not self.meta_path.exists():
                return {}
            try:
                return json.loads(self.meta_path.read_text(encoding="utf-8"))
            except Exception:
                return {}

    def _maybe_prune_unlocked(self, file_path: Path) -> None:
        if not file_path.exists():
            return
        # Amortize pruning so we don't rewrite the full file on every single write when small
        count = self._write_counts.get(file_path, 0) + 1
        self._write_counts[file_path] = count
        prune_interval = max(1, self.max_entries // 4)
        if count < self.max_entries and count % prune_interval != 0:
            return
        try:
            lines = file_path.read_text(encoding="utf-8").splitlines()
            if len(lines) > self.max_entries:
                kept = lines[-self.max_entries :]
                _atomic_write_text(file_path, "\n".join(kept) + "\n")
                self._write_counts[file_path] = len(kept)
        except OSError:
            pass

    def get_exchanges(
        self,
        time_window_seconds: Optional[float] = None,
        reference_time: Optional[float] = None,
    ) -> List[HttpExchange]:
        """Reads recorded HTTP exchanges, optionally filtered to [ref_now - window, ref_now]."""
        with self._state_lock():
            if not self.exchanges_path.exists():
                return []
            raw_lines = self.exchanges_path.read_text(encoding="utf-8").splitlines()

        has_window = time_window_seconds is not None and time_window_seconds > 0
        ref_now = reference_time if reference_time is not None else time.time()
        cutoff = ref_now - float(time_window_seconds) if has_window else 0.0

        results: List[HttpExchange] = []
        for raw_line in raw_lines:
            line = raw_line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
                ex = HttpExchange.from_dict(data)
                if not has_window or (cutoff <= ex.timestamp <= ref_now):
                    results.append(ex)
            except (json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
                _logger.debug("Skipping malformed recorded exchange line: %s", exc)
                continue
        return results

    def select_target_exchange(
        self,
        time_window_seconds: Optional[float] = 30.0,
        last_error: bool = True,
        reference_time: Optional[float] = None,
        allow_fallback: bool = True,
    ) -> Tuple[Optional[HttpExchange], List[HttpExchange]]:
        """Selects the target exchange (e.g. most recent error) and all exchanges in the time window."""
        window_exchanges = self.get_exchanges(
            time_window_seconds=time_window_seconds, reference_time=reference_time
        )
        if not window_exchanges and allow_fallback:
            all_exchanges = self.get_exchanges(time_window_seconds=None)
            if not all_exchanges:
                return None, []
            latest_ts = max(e.timestamp for e in all_exchanges)
            if time_window_seconds is not None and time_window_seconds > 0:
                cutoff = latest_ts - float(time_window_seconds)
                window_exchanges = [e for e in all_exchanges if cutoff <= e.timestamp <= latest_ts]
            else:
                window_exchanges = all_exchanges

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
        """Reads recorded application logs within [ref_now - window, ref_now]."""
        with self._state_lock():
            if not self.logs_path.exists():
                return []
            raw_lines = self.logs_path.read_text(encoding="utf-8").splitlines()

        has_window = time_window_seconds is not None and time_window_seconds > 0
        ref_now = reference_time if reference_time is not None else time.time()
        cutoff = ref_now - float(time_window_seconds) if has_window else 0.0

        logs: List[Dict[str, Any]] = []
        for raw_line in raw_lines:
            line = raw_line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
                ts = float(entry.get("timestamp", 0.0))
                if not has_window or (cutoff <= ts <= ref_now):
                    logs.append(entry)
            except (json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
                _logger.debug("Skipping malformed recorded log line: %s", exc)
                continue
        return logs

    def clear(self) -> None:
        """Clears all recorded exchanges and logs."""
        with self._state_lock():
            if self.exchanges_path.exists():
                self.exchanges_path.unlink()
            if self.logs_path.exists():
                self.logs_path.unlink()
            self._write_counts.clear()


def _merge_headers(header_pairs: List[Tuple[str, str]]) -> Dict[str, str]:
    """Merges header pairs without losing duplicate header values (e.g., multiple Set-Cookie)."""
    merged: Dict[str, str] = {}
    for k, v in header_pairs:
        if k in merged:
            merged[k] = f"{merged[k]}, {v}"
        else:
            merged[k] = v
    return merged


def _parse_status_code(status_str: str) -> int:
    try:
        return int(status_str.split(" ", 1)[0])
    except (ValueError, IndexError):
        return 500


class CapsuleWSGIMiddleware:
    """Drop-in WSGI middleware that records HTTP requests, SQLite queries, and unhandled exceptions."""

    def __init__(
        self,
        wsgi_app: Callable[..., Any],
        recorder: Optional[FlightRecorder] = None,
        db_connection_getter: Optional[Callable[[], Optional[sqlite3.Connection]]] = None,
        re_raise_exceptions: bool = False,
        max_body_bytes: int = 1024 * 1024,
    ) -> None:
        self.wsgi_app = wsgi_app
        self.recorder = recorder or FlightRecorder()
        self.db_connection_getter = db_connection_getter
        self.re_raise_exceptions = re_raise_exceptions
        self.max_body_bytes = max_body_bytes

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

        # Read request body safely with cap and rewind wsgi.input
        body_bytes = b""
        try:
            content_length = int(environ.get("CONTENT_LENGTH") or 0)
        except ValueError:
            content_length = 0
        if "wsgi.input" in environ:
            if content_length > 0:
                to_read = min(content_length, self.max_body_bytes)
                body_bytes = environ["wsgi.input"].read(to_read)
                if content_length <= self.max_body_bytes:
                    environ["wsgi.input"] = io.BytesIO(body_bytes)
                else:
                    rest = environ["wsgi.input"].read(content_length - to_read)
                    environ["wsgi.input"] = io.BytesIO(body_bytes + rest)
            elif environ.get("HTTP_TRANSFER_ENCODING", "").lower() == "chunked":
                body_bytes = environ["wsgi.input"].read(self.max_body_bytes)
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
        response_started = False

        def _custom_start_response(
            status: str, headers: List[Tuple[str, str]], exc_info: Any = None
        ) -> Any:
            nonlocal captured_status, captured_headers, response_started
            captured_status = status
            captured_headers = list(headers)
            response_started = True
            return start_response(status, headers, exc_info)

        resp_chunks: List[bytes] = []
        captured_resp_len = 0
        error_type: Optional[str] = None
        error_msg: Optional[str] = None
        tb_str: Optional[str] = None
        app_iter: Any = None

        try:
            try:
                app_iter = self.wsgi_app(environ, _custom_start_response)
                for chunk in app_iter:
                    chunk_b = chunk.encode("utf-8") if isinstance(chunk, str) else chunk
                    resp_chunks.append(chunk_b)
                    captured_resp_len += len(chunk_b)
            finally:
                if app_iter is not None and hasattr(app_iter, "close"):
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
            if not response_started:
                start_response(captured_status, captured_headers)
            else:
                start_response(captured_status, captured_headers, sys.exc_info())
        finally:
            if conn is not None:
                tracer.detach(conn)

            duration_ms = round((time.time() - start_ts) * 1000.0, 3)
            status_code = _parse_status_code(captured_status)
            resp_bytes = b"".join(resp_chunks)[: self.max_body_bytes]
            resp_body_str: Optional[str] = None
            resp_body_b64: Optional[str] = None
            if resp_bytes:
                try:
                    resp_body_str = resp_bytes.decode("utf-8")
                except UnicodeDecodeError:
                    resp_body_b64 = base64.b64encode(resp_bytes).decode("ascii")

            if status_code >= 400 and resp_body_str and not error_type:
                try:
                    parsed_err = json.loads(resp_body_str)
                    if isinstance(parsed_err, dict):
                        error_type = parsed_err.get("error") or parsed_err.get("error_type")
                        error_msg = parsed_err.get("message") or parsed_err.get("detail")
                        tb_str = parsed_err.get("traceback")
                except (json.JSONDecodeError, TypeError, ValueError) as exc:
                    _logger.debug("Error response body is not JSON: %s", exc)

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
                response_headers=_merge_headers(captured_headers),
                response_body=resp_body_str,
                response_body_base64=resp_body_b64,
                error_type=error_type,
                error_message=error_msg,
                traceback=tb_str,
                sql_queries=list(tracer.queries),
                touched_tables=list(tracer.touched_tables),
                touched_row_hints=dict(tracer.condition_hints),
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
        max_body_bytes: int = 1024 * 1024,
    ) -> None:
        parsed_target = urlsplit(target_base_url)
        if parsed_target.scheme not in ("http", "https") or not parsed_target.netloc:
            raise ValueError(
                f"Invalid target URL {target_base_url!r}: only http:// and https:// URLs are allowed."
            )
        self.target_base_url = target_base_url.rstrip("/")
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.recorder = recorder or FlightRecorder()
        self.max_body_bytes = max_body_bytes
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

                req_headers = _merge_headers(list(self.headers.items()))
                forward_headers = {
                    k: v
                    for k, v in req_headers.items()
                    if k.lower() not in _HOP_BY_HOP_HEADERS
                }
                try:
                    content_len = max(0, int(self.headers.get("Content-Length", "0") or "0"))
                except ValueError:
                    content_len = 0
                req_body_bytes = (
                    self.rfile.read(min(content_len, outer.max_body_bytes))
                    if content_len > 0
                    else b""
                )
                req_body_str: Optional[str] = None
                req_body_b64: Optional[str] = None
                if req_body_bytes:
                    try:
                        req_body_str = req_body_bytes.decode("utf-8")
                    except UnicodeDecodeError:
                        req_body_b64 = base64.b64encode(req_body_bytes).decode("ascii")

                upstream_url = f"{outer.target_base_url}{self.path}"
                req = urllib.request.Request(  # noqa: S310 - scheme validated in __init__
                    upstream_url,
                    data=req_body_bytes if req_body_bytes else None,
                    headers=forward_headers,
                    method=self.command,
                )

                resp_status = 502
                resp_headers: Dict[str, str] = {}
                resp_bytes = b""
                error_type: Optional[str] = None
                error_msg: Optional[str] = None
                tb_str: Optional[str] = None

                try:
                    with _NO_REDIRECT_OPENER.open(req, timeout=10) as upstream_resp:
                        resp_status = upstream_resp.status
                        resp_headers = _merge_headers(list(upstream_resp.headers.items()))
                        resp_bytes = upstream_resp.read(outer.max_body_bytes)
                except urllib.error.HTTPError as http_err:
                    try:
                        resp_status = http_err.code
                        resp_headers = (
                            _merge_headers(list(http_err.headers.items()))
                            if http_err.headers
                            else {}
                        )
                        resp_bytes = http_err.read(outer.max_body_bytes) if http_err.fp else b""
                    finally:
                        http_err.close()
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
                resp_body_b64: Optional[str] = None
                if resp_bytes:
                    try:
                        resp_body_str = resp_bytes.decode("utf-8")
                    except UnicodeDecodeError:
                        resp_body_b64 = base64.b64encode(resp_bytes).decode("ascii")

                if resp_status >= 400 and resp_body_str and not error_type:
                    try:
                        parsed_json = json.loads(resp_body_str)
                        if isinstance(parsed_json, dict):
                            error_type = parsed_json.get("error") or parsed_json.get("error_type")
                            error_msg = parsed_json.get("message") or parsed_json.get("detail")
                            tb_str = parsed_json.get("traceback")
                    except (json.JSONDecodeError, TypeError, ValueError) as exc:
                        _logger.debug("Proxy error response body is not JSON: %s", exc)

                duration_ms = round((time.time() - start_ts) * 1000.0, 3)
                client_ip = str(self.client_address[0]) if self.client_address else "127.0.0.1"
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
                    request_body_base64=req_body_b64,
                    request_content_type=self.headers.get("Content-Type", ""),
                    response_status=resp_status,
                    response_headers=resp_headers,
                    response_body=resp_body_str,
                    response_body_base64=resp_body_b64,
                    error_type=error_type,
                    error_message=error_msg,
                    traceback=tb_str,
                    client_ip=client_ip,
                )
                outer.recorder.record_exchange(exchange)

                self.send_response(resp_status)
                for hk, hv in resp_headers.items():
                    if hk.lower() not in ("transfer-encoding", "content-length", "server", "date", "connection"):
                        self.send_header(hk, hv)
                self.send_header("Content-Length", str(len(resp_bytes)))
                self.end_headers()
                if resp_bytes and self.command != "HEAD":
                    self.wfile.write(resp_bytes)

            do_GET = _handle_any
            do_POST = _handle_any
            do_PUT = _handle_any
            do_DELETE = _handle_any
            do_PATCH = _handle_any
            do_HEAD = _handle_any
            do_OPTIONS = _handle_any

        class _DaemonThreadingHTTPServer(ThreadingHTTPServer):
            daemon_threads = True

        self._server = _DaemonThreadingHTTPServer((self.listen_host, self.listen_port), _ProxyHandler)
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
