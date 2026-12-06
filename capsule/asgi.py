"""Zero-dependency ASGI 3.0 middleware and Python logging.Handler for Capsule."""

from __future__ import annotations

import base64
import logging
import time
import traceback
from typing import Any, Awaitable, Callable, Dict, List, Optional
from urllib.parse import parse_qs

from .models import HttpExchange
from .recorder import FlightRecorder


class CapsuleASGIMiddleware:
    """Drop-in ASGI 3.0 middleware for FastAPI, Starlette, Quart, and Litestar apps."""

    def __init__(
        self,
        asgi_app: Callable[..., Awaitable[Any]],
        recorder: Optional[FlightRecorder] = None,
        re_raise_exceptions: bool = True,
    ) -> None:
        self.asgi_app = asgi_app
        self.recorder = recorder or FlightRecorder()
        self.re_raise_exceptions = re_raise_exceptions

    async def __call__(
        self,
        scope: Dict[str, Any],
        receive: Callable[[], Awaitable[Dict[str, Any]]],
        send: Callable[[Dict[str, Any]], Awaitable[None]],
    ) -> None:
        if scope.get("type") != "http":
            await self.asgi_app(scope, receive, send)
            return

        start_ts = time.time()
        method = str(scope.get("method", "GET")).upper()
        path = str(scope.get("path", "/"))
        raw_qs = scope.get("query_string", b"")
        query_string = raw_qs.decode("latin-1") if isinstance(raw_qs, (bytes, bytearray)) else str(raw_qs)
        query_params = parse_qs(query_string, keep_blank_values=True)

        req_headers: Dict[str, str] = {}
        for k_b, v_b in scope.get("headers", ()):
            k = k_b.decode("latin-1") if isinstance(k_b, (bytes, bytearray)) else str(k_b)
            v = v_b.decode("latin-1") if isinstance(v_b, (bytes, bytearray)) else str(v_b)
            req_headers[k.title()] = v

        scheme = scope.get("scheme", "http")
        server = scope.get("server") or ("127.0.0.1", 8000)
        host_hdr = req_headers.get("Host") or f"{server[0]}:{server[1]}"
        url = f"{scheme}://{host_hdr}{path}" + (f"?{query_string}" if query_string else "")
        client = scope.get("client")
        client_ip = str(client[0]) if client else "127.0.0.1"

        # Buffer request body while forwarding chunks transparently
        req_body_chunks: List[bytes] = []

        async def _wrapped_receive() -> Dict[str, Any]:
            message = await receive()
            if message.get("type") == "http.request":
                chunk = message.get("body", b"")
                if chunk:
                    req_body_chunks.append(bytes(chunk))
            return message

        resp_status = 500
        resp_headers: Dict[str, str] = {}
        resp_body_chunks: List[bytes] = []

        async def _wrapped_send(message: Dict[str, Any]) -> None:
            nonlocal resp_status
            msg_type = message.get("type")
            if msg_type == "http.response.start":
                resp_status = int(message.get("status", 200))
                for k_b, v_b in message.get("headers", ()):
                    k = k_b.decode("latin-1") if isinstance(k_b, (bytes, bytearray)) else str(k_b)
                    v = v_b.decode("latin-1") if isinstance(v_b, (bytes, bytearray)) else str(v_b)
                    resp_headers[k.title()] = v
            elif msg_type == "http.response.body":
                chunk = message.get("body", b"")
                if chunk:
                    resp_body_chunks.append(bytes(chunk))
            await send(message)

        error_type: Optional[str] = None
        error_message: Optional[str] = None
        tb_text: Optional[str] = None
        caught: Optional[BaseException] = None

        try:
            await self.asgi_app(scope, _wrapped_receive, _wrapped_send)
        except Exception as exc:
            caught = exc
            resp_status = 500
            error_type = type(exc).__name__
            error_message = str(exc)
            tb_text = traceback.format_exc()

        duration_ms = round((time.time() - start_ts) * 1000.0, 3)
        req_bytes = b"".join(req_body_chunks)
        resp_bytes = b"".join(resp_body_chunks)

        req_body_str, req_body_b64 = _decode_body(req_bytes)
        resp_body_str, resp_body_b64 = _decode_body(resp_bytes)

        exchange = HttpExchange(
            timestamp=start_ts,
            duration_ms=duration_ms,
            method=method,
            url=url,
            path=path,
            query_string=query_string,
            query_params=query_params,
            request_headers=req_headers,
            request_body=req_body_str,
            request_body_base64=req_body_b64,
            request_content_type=req_headers.get("Content-Type", ""),
            response_status=resp_status,
            response_headers=resp_headers,
            response_body=resp_body_str,
            response_body_base64=resp_body_b64,
            error_type=error_type,
            error_message=error_message,
            traceback=tb_text,
            client_ip=client_ip,
        )
        self.recorder.record_exchange(exchange)

        if caught is not None and self.re_raise_exceptions:
            raise caught


def _decode_body(data: bytes) -> tuple[Optional[str], Optional[str]]:
    if not data:
        return None, None
    try:
        return data.decode("utf-8"), None
    except UnicodeDecodeError:
        return None, base64.b64encode(data).decode("ascii")


class CapsuleLogHandler(logging.Handler):
    """Standard-library logging.Handler that streams logs directly into a FlightRecorder."""

    def __init__(
        self,
        recorder: Optional[FlightRecorder] = None,
        level: int = logging.INFO,
    ) -> None:
        super().__init__(level=level)
        self.recorder = recorder or FlightRecorder()

    def emit(self, record: logging.LogRecord) -> None:
        try:
            msg = self.format(record)
            extra: Dict[str, Any] = {
                "filename": record.filename,
                "lineno": record.lineno,
                "funcName": record.funcName,
            }
            if record.exc_info:
                extra["exception"] = "".join(traceback.format_exception(*record.exc_info))
            self.recorder.record_log(
                message=msg,
                level=record.levelname,
                logger_name=record.name,
                request_id=getattr(record, "request_id", None),
                extra=extra,
                timestamp=record.created,
            )
        except Exception:
            self.handleError(record)
