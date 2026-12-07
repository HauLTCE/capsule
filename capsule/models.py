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
    """Raised when a .capsule file is malformed or has an unsupported version."""


class CapsuleReplayError(CapsuleError):
    """Raised when replaying a capsule fails unexpectedly."""


class CapsulePackError(CapsuleError):
    """Raised when packing a capsule encounters an unrecoverable error."""


def _require_dict(data: Any, context: str) -> Dict[str, Any]:
    if not isinstance(data, dict):
        raise CapsuleFormatError(f"Expected JSON object for {context}, got {type(data).__name__}")
    return data


def _require_float(val: Any, default: float, field_name: str) -> float:
    if val is None:
        return default
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise CapsuleFormatError(f"Invalid numeric value for '{field_name}': {val!r}")
    return float(val)


def _require_int(val: Any, default: int, field_name: str) -> int:
    if val is None:
        return default
    if isinstance(val, bool) or not isinstance(val, int):
        raise CapsuleFormatError(f"Invalid integer value for '{field_name}': {val!r}")
    return int(val)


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
    touched_row_hints: Dict[str, List[Any]] = field(default_factory=dict)
    client_ip: str = "127.0.0.1"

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
        raw = _require_dict(data, "HttpExchange")
        known = {f.name for f in cls.__dataclass_fields__.values()}
        filtered = {k: v for k, v in raw.items() if k in known}
        # Backwards compatibility for legacy archives using `touched_row_Hints`
        if "touched_row_hints" not in filtered and "touched_row_Hints" in raw:
            filtered["touched_row_hints"] = raw["touched_row_Hints"]
        if "timestamp" in filtered:
            filtered["timestamp"] = _require_float(filtered["timestamp"], time.time(), "timestamp")
        if "duration_ms" in filtered:
            filtered["duration_ms"] = _require_float(filtered["duration_ms"], 0.0, "duration_ms")
        if "response_status" in filtered:
            filtered["response_status"] = _require_int(filtered["response_status"], 200, "response_status")
        for dict_field in ("query_params", "request_headers", "response_headers", "touched_row_hints"):
            if dict_field in filtered and not isinstance(filtered[dict_field], dict):
                raise CapsuleFormatError(f"Field '{dict_field}' must be a dict")
        for list_field in ("sql_queries", "touched_tables"):
            if list_field in filtered and not isinstance(filtered[list_field], list):
                raise CapsuleFormatError(f"Field '{list_field}' must be a list")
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
        raw = _require_dict(data, "DbTableSnapshot")
        if "table_name" not in raw or "create_sql" not in raw:
            raise CapsuleFormatError("DbTableSnapshot missing required 'table_name' or 'create_sql'")
        known = {f.name for f in cls.__dataclass_fields__.values()}
        filtered = {k: v for k, v in raw.items() if k in known}
        if "total_rows_in_db" in filtered:
            filtered["total_rows_in_db"] = _require_int(
                filtered["total_rows_in_db"], 0, "total_rows_in_db"
            )
        for list_field in ("columns", "primary_keys", "indexes_sql", "rows"):
            if list_field in filtered and not isinstance(filtered[list_field], list):
                raise CapsuleFormatError(f"DbTableSnapshot '{list_field}' must be a list")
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
        raw = _require_dict(data, "DatabaseSlice")
        tables_raw = raw.get("tables", {})
        if not isinstance(tables_raw, dict):
            raise CapsuleFormatError("DatabaseSlice 'tables' must be a dict")
        tables = {
            str(k): DbTableSnapshot.from_dict(v) if isinstance(v, dict) else v
            for k, v in tables_raw.items()
        }
        exec_queries = raw.get("executed_queries", [])
        if not isinstance(exec_queries, list):
            raise CapsuleFormatError("DatabaseSlice 'executed_queries' must be a list")
        return cls(
            engine=str(raw.get("engine", "sqlite3")),
            source_db_path=str(raw.get("source_db_path", "")),
            tables=tables,
            executed_queries=exec_queries,
            total_captured_rows=_require_int(
                raw.get("total_captured_rows", 0), 0, "total_captured_rows"
            ),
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
        raw = _require_dict(data, "GitSnapshot")
        known = {f.name for f in cls.__dataclass_fields__.values()}
        filtered = {k: v for k, v in raw.items() if k in known}
        if "untracked_files" in filtered and not isinstance(filtered["untracked_files"], dict):
            raise CapsuleFormatError("GitSnapshot 'untracked_files' must be a dict")
        if "recent_commits" in filtered and not isinstance(filtered["recent_commits"], list):
            raise CapsuleFormatError("GitSnapshot 'recent_commits' must be a list")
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
        raw = _require_dict(data, "EnvSnapshot")
        known = {f.name for f in cls.__dataclass_fields__.values()}
        filtered = {k: v for k, v in raw.items() if k in known}
        if "redacted_count" in filtered:
            filtered["redacted_count"] = _require_int(
                filtered["redacted_count"], 0, "redacted_count"
            )
        for dict_field in ("env_vars", "dotenv_files", "config_files", "runtime_info"):
            if dict_field in filtered and not isinstance(filtered[dict_field], dict):
                raise CapsuleFormatError(f"EnvSnapshot '{dict_field}' must be a dict")
        if "redacted_keys" in filtered and not isinstance(filtered["redacted_keys"], list):
            raise CapsuleFormatError("EnvSnapshot 'redacted_keys' must be a list")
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
        raw = _require_dict(data, "CapsuleBundle")
        target_raw = raw.get("target_request")
        if target_raw is not None and not isinstance(target_raw, dict):
            raise CapsuleFormatError("CapsuleBundle 'target_request' must be a dict or null")
        target_req = HttpExchange.from_dict(target_raw) if isinstance(target_raw, dict) else None

        window_raw = raw.get("window_requests")
        if window_raw is None:
            window_raw = []
        if not isinstance(window_raw, list):
            raise CapsuleFormatError("CapsuleBundle 'window_requests' must be a list")
        window_reqs = [
            HttpExchange.from_dict(r) if isinstance(r, dict) else r
            for r in window_raw
        ]

        db_raw = raw.get("database")
        db_slice = DatabaseSlice.from_dict(db_raw) if db_raw is not None else DatabaseSlice()
        git_raw = raw.get("git")
        git_snap = GitSnapshot.from_dict(git_raw) if git_raw is not None else GitSnapshot()
        env_raw = raw.get("environment")
        env_snap = EnvSnapshot.from_dict(env_raw) if env_raw is not None else EnvSnapshot()

        logs = raw.get("logs", [])
        if not isinstance(logs, list):
            raise CapsuleFormatError("CapsuleBundle 'logs' must be a list")
        app_snapshot = raw.get("app_snapshot", {})
        if not isinstance(app_snapshot, dict):
            raise CapsuleFormatError("CapsuleBundle 'app_snapshot' must be a dict")
        metadata = raw.get("metadata", {})
        if not isinstance(metadata, dict):
            raise CapsuleFormatError("CapsuleBundle 'metadata' must be a dict")

        return cls(
            capsule_id=str(raw.get("capsule_id") or uuid.uuid4()),
            schema_version=str(raw.get("schema_version") or "1.0.0"),
            created_at=_require_float(raw.get("created_at"), time.time(), "created_at"),
            time_window_seconds=_require_float(
                raw.get("time_window_seconds"), 30.0, "time_window_seconds"
            ),
            last_error_only=bool(raw.get("last_error_only", True)),
            summary=str(raw.get("summary") or ""),
            target_request=target_req,
            window_requests=window_reqs,
            database=db_slice,
            git=git_snap,
            environment=env_snap,
            logs=logs,
            app_snapshot=app_snapshot,
            metadata=metadata,
        )
