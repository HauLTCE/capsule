"""Capsule: Localhost flight recorder and 2-second crash reproduction CLI."""

from .cli import _VERSION as __version__, build_parser, main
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
    "CapsuleReverseProxy",
    "CapsulePacker",
    "CapsuleReplayer",
    "CapsuleDiffer",
    "setup_demo_environment",
]
