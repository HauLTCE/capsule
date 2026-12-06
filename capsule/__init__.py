"""Capsule: Localhost flight recorder and 2-second crash reproduction CLI."""

from .asgi import CapsuleASGIMiddleware, CapsuleLogHandler
from .cli import build_parser, main
from .exporters import CapsuleExporter, re_redact_bundle
from .db_tracer import DatabaseReplayer, DatabaseSnapshotter, SQLiteTracer, SQLQueryAnalyzer
from .engine import CapsuleDiffer, CapsulePacker, CapsuleReplayer, setup_demo_environment
from .git_tracker import GitCapturer, GitReplayer
from .models import (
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
from .recorder import CapsuleReverseProxy, CapsuleWSGIMiddleware, FlightRecorder
from .redactor import SecretScrubber
from .serializer import CapsuleSerializer

__version__ = "1.1.0"

__all__ = [
    "__version__",
    "build_parser",
    "main",
    "CapsuleBundle",
    "CapsuleError",
    "CapsuleFormatError",
    "CapsuleIntegrityError",
    "CapsulePackError",
    "CapsuleReplayError",
    "DatabaseSlice",
    "DbTableSnapshot",
    "EnvSnapshot",
    "GitSnapshot",
    "HttpExchange",
    "SecretScrubber",
    "CapsuleSerializer",
    "SQLQueryAnalyzer",
    "SQLiteTracer",
    "DatabaseSnapshotter",
    "DatabaseReplayer",
    "GitCapturer",
    "GitReplayer",
    "FlightRecorder",
    "CapsuleWSGIMiddleware",
    "CapsuleASGIMiddleware",
    "CapsuleLogHandler",
    "CapsuleExporter",
    "re_redact_bundle",
    "CapsuleReverseProxy",
    "CapsulePacker",
    "CapsuleReplayer",
    "CapsuleDiffer",
    "setup_demo_environment",
]
