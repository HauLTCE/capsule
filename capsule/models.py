"""Data models and exceptions for Capsule CLI."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import time
from typing import Any, Dict, List, Optional
import uuid


class CapsuleError(Exception):
    """Base exception for all Capsule errors."""


class CapsuleIntegrityError(CapsuleError):
    """Raised when a .capsule file fails checksum, magic header, or HMAC verification."""


class CapsuleFormatError(CapsuleError):
    """Raised when a .capsule file is malformed or unsupported version."""


class CapsuleReplayError(CapsuleError):
    """Raised when replaying a capsule fails unexpectedly."""


class CapsulePackError(CapsuleError):
    """Raised when packing a capsule encounters an unrecoverable error."""


@dataclass
class HttpExchange:
    """Represents a single captured HTTP request/response cycle."""

    request_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: float = field(default_factory=time.time)
    duration_ms: float = 0.0
    method: str = "GET"
    url: str = "http://localhost/"
    path: str = "/"
    query_string: str = ""
    query_params: Dict[str, List[str]] = field(default_factory=dict)
    request_headers: Dict[str, str] = field(default_factory=dict)
    request_body: Optional[str] = None
    request_body_base64: Optional[str] = None
    request_content_type: str = ""
    response_status: int = 200
    response_headers: Dict[str, str] = field(default_factory=dict)
    response_body: Optional[str] = None
    response_body_base64: Optional[str] = None
    error_type: Optional[str] = None
    error_message: Optional[str] = None
    traceback: Optional[str] = None
    sql_queries: List[Dict[str, Any]] = field(default_factory=list)
    touched_tables: List[str] = field(default_factory=list)
    touched_row_Hints: Dict[str, List[Any]] = field(default_factory=dict)
    client_ip: str = "127.0.0.1"

    @property
    def touched_row_hints(self) -> Dict[str, List[Any]]:
        """PEP 8 alias for `touched_row_Hints`."""
        return self.touched_row_Hints

    @property
    def is_error(self) -> bool:
        """Returns True if this exchange represents a failed request or unhandled exception."""
        return (
            self.response_status >= 400
            or bool(self.error_type)
            or bool(self.traceback)
        )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "HttpExchange":
        known = {f.name for f in cls.__dataclass_fields__.values()}
        filtered = {k: v for k, v in data.items() if k in known}
        if "touched_row_hints" in data and "touched_row_Hints" not in filtered:
            filtered["touched_row_Hints"] = data["touched_row_hints"]
        return cls(**filtered)


@dataclass
class DbTableSnapshot:
    """Represents schema and captured rows for a single database table."""

    table_name: str
    create_sql: str
    columns: List[str] = field(default_factory=list)
    primary_keys: List[str] = field(default_factory=list)
    indexes_sql: List[str] = field(default_factory=list)
    rows: List[Dict[str, Any]] = field(default_factory=list)
    total_rows_in_db: int = 0
    capture_reason: str = "touched_by_request"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "DbTableSnapshot":
        known = {f.name for f in cls.__dataclass_fields__.values()}
        filtered = {k: v for k, v in data.items() if k in known}
        return cls(**filtered)


@dataclass
class DatabaseSlice:
    """Represents the subset of database state touched during the capture window."""

    engine: str = "sqlite3"
    source_db_path: str = ""
    tables: Dict[str, DbTableSnapshot] = field(default_factory=dict)
    executed_queries: List[Dict[str, Any]] = field(default_factory=list)
    total_captured_rows: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "engine": self.engine,
            "source_db_path": self.source_db_path,
            "tables": {k: v.to_dict() for k, v in self.tables.items()},
            "executed_queries": self.executed_queries,
            "total_captured_rows": self.total_captured_rows,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "DatabaseSlice":
        tables_raw = data.get("tables", {})
        tables = {
            k: DbTableSnapshot.from_dict(v) if isinstance(v, dict) else v
            for k, v in tables_raw.items()
        }
        return cls(
            engine=data.get("engine", "sqlite3"),
            source_db_path=data.get("source_db_path", ""),
            tables=tables,
            executed_queries=data.get("executed_queries", []),
            total_captured_rows=data.get("total_captured_rows", 0),
        )


@dataclass
class GitSnapshot:
    """Represents the local git repository state at the moment of packing."""

    is_git_repo: bool = False
    commit_sha: str = ""
    branch: str = ""
    is_dirty: bool = False
    staged_diff: str = ""
    unstaged_diff: str = ""
    untracked_files: Dict[str, str] = field(default_factory=dict)
    recent_commits: List[Dict[str, str]] = field(default_factory=list)
    repo_root: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "GitSnapshot":
        known = {f.name for f in cls.__dataclass_fields__.values()}
        filtered = {k: v for k, v in data.items() if k in known}
        return cls(**filtered)


@dataclass
class EnvSnapshot:
    """Represents the scrubbed environment and configuration state."""

    env_vars: Dict[str, str] = field(default_factory=dict)
    dotenv_files: Dict[str, Dict[str, str]] = field(default_factory=dict)
    config_files: Dict[str, Any] = field(default_factory=dict)
    runtime_info: Dict[str, Any] = field(default_factory=dict)
    redacted_count: int = 0
    redacted_keys: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "EnvSnapshot":
        known = {f.name for f in cls.__dataclass_fields__.values()}
        filtered = {k: v for k, v in data.items() if k in known}
        return cls(**filtered)


@dataclass
class CapsuleBundle:
    """Complete self-contained reproduction bundle stored in a .capsule file."""

    capsule_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    schema_version: str = "1.0.0"
    created_at: float = field(default_factory=time.time)
    time_window_seconds: float = 30.0
    last_error_only: bool = True
    summary: str = ""
    target_request: Optional[HttpExchange] = None
    window_requests: List[HttpExchange] = field(default_factory=list)
    database: DatabaseSlice = field(default_factory=DatabaseSlice)
    git: GitSnapshot = field(default_factory=GitSnapshot)
    environment: EnvSnapshot = field(default_factory=EnvSnapshot)
    logs: List[Dict[str, Any]] = field(default_factory=list)
    app_snapshot: Dict[str, str] = field(default_factory=dict)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "capsule_id": self.capsule_id,
            "schema_version": self.schema_version,
            "created_at": self.created_at,
            "time_window_seconds": self.time_window_seconds,
            "last_error_only": self.last_error_only,
            "summary": self.summary,
            "target_request": self.target_request.to_dict() if self.target_request else None,
            "window_requests": [r.to_dict() for r in self.window_requests],
            "database": self.database.to_dict(),
            "git": self.git.to_dict(),
            "environment": self.environment.to_dict(),
            "logs": self.logs,
            "app_snapshot": self.app_snapshot,
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CapsuleBundle":
        target_raw = data.get("target_request")
        target_req = HttpExchange.from_dict(target_raw) if isinstance(target_raw, dict) else None
        window_reqs = [
            HttpExchange.from_dict(r) if isinstance(r, dict) else r
            for r in data.get("window_requests", [])
        ]
        db_raw = data.get("database", {})
        db_slice = DatabaseSlice.from_dict(db_raw) if isinstance(db_raw, dict) else DatabaseSlice()
        git_raw = data.get("git", {})
        git_snap = GitSnapshot.from_dict(git_raw) if isinstance(git_raw, dict) else GitSnapshot()
        env_raw = data.get("environment", {})
        env_snap = EnvSnapshot.from_dict(env_raw) if isinstance(env_raw, dict) else EnvSnapshot()

        return cls(
            capsule_id=data.get("capsule_id", str(uuid.uuid4())),
            schema_version=data.get("schema_version", "1.0.0"),
            created_at=float(data.get("created_at", time.time())),
            time_window_seconds=float(data.get("time_window_seconds", 30.0)),
            last_error_only=bool(data.get("last_error_only", True)),
            summary=data.get("summary", ""),
            target_request=target_req,
            window_requests=window_reqs,
            database=db_slice,
            git=git_snap,
            environment=env_snap,
            logs=data.get("logs", []),
            app_snapshot=data.get("app_snapshot", {}),
            metadata=data.get("metadata", {}),
        )
