"""Database query tracer, touched-row extractor, and sandbox database reconstructor."""

from __future__ import annotations

import base64
import logging
import json
from pathlib import Path
import re
import sqlite3
import threading
import time
from typing import Any, Dict, List, Optional, Set, Tuple, Union
from urllib.parse import quote

from .models import CapsuleReplayError, DatabaseSlice, DbTableSnapshot, HttpExchange
from .redactor import SecretScrubber


_logger = logging.getLogger(__name__)

def _quote_ident(name: str) -> str:
    """Safely double-quote a SQLite identifier, escaping embedded double quotes."""
    return '"' + name.replace('"', '""') + '"'


def _singularize(name: str) -> str:
    """Converts common English plural table names to singular without corrupting ss/us/ies."""
    low = name.lower()
    if len(low) <= 2:
        return low
    if low.endswith("ies") and len(low) > 3:
        return low[:-3] + "y"
    if low.endswith(("ss", "us", "is")):
        return low
    if low.endswith(("ses", "xes", "zes", "ches", "shes")) and len(low) > 3:
        return low[:-2]
    if low.endswith("s"):
        return low[:-1]
    return low


class SQLQueryAnalyzer:
    """Extracts touched tables and column/value filter hints from SQL statements."""

    _BLOCK_COMMENT_RE = re.compile(r"/\*[\s\S]*?\*/")
    _LINE_COMMENT_RE = re.compile(r"--[^\r\n]*")
    _STRING_LITERAL_RE = re.compile(r"'(?:''|[^'])*'")

    _CTE_NAME_RE = re.compile(r"\bWITH\s+(?:RECURSIVE\s+)?([a-zA-Z_][a-zA-Z0-9_]*)\s+AS\s*\(", re.IGNORECASE)

    TABLE_PATTERNS: Tuple[re.Pattern[str], ...] = (
        re.compile(r"\bFROM\s+(?:[`\"'\[]?[a-zA-Z_][a-zA-Z0-9_]*[`\"'\]]?\.)?[`\"'\[]?([a-zA-Z_][a-zA-Z0-9_]*)[`\"'\]]?", re.IGNORECASE),
        re.compile(r"\bJOIN\s+(?:[`\"'\[]?[a-zA-Z_][a-zA-Z0-9_]*[`\"'\]]?\.)?[`\"'\[]?([a-zA-Z_][a-zA-Z0-9_]*)[`\"'\]]?", re.IGNORECASE),
        re.compile(r"\bINTO\s+(?:[`\"'\[]?[a-zA-Z_][a-zA-Z0-9_]*[`\"'\]]?\.)?[`\"'\[]?([a-zA-Z_][a-zA-Z0-9_]*)[`\"'\]]?", re.IGNORECASE),
        re.compile(r"\bUPDATE\s+(?:OR\s+\w+\s+)?(?:[`\"'\[]?[a-zA-Z_][a-zA-Z0-9_]*[`\"'\]]?\.)?[`\"'\[]?([a-zA-Z_][a-zA-Z0-9_]*)[`\"'\]]?", re.IGNORECASE),
        re.compile(r"\bDELETE\s+FROM\s+(?:[`\"'\[]?[a-zA-Z_][a-zA-Z0-9_]*[`\"'\]]?\.)?[`\"'\[]?([a-zA-Z_][a-zA-Z0-9_]*)[`\"'\]]?", re.IGNORECASE),
        re.compile(r"\bTABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:[`\"'\[]?[a-zA-Z_][a-zA-Z0-9_]*[`\"'\]]?\.)?[`\"'\[]?([a-zA-Z_][a-zA-Z0-9_]*)[`\"'\]]?", re.IGNORECASE),
    )

    # Matches col = 'val', col = 123, table.col = 'val'
    EQUALITY_PATTERN: re.Pattern[str] = re.compile(
        r"(?:([a-zA-Z_][a-zA-Z0-9_]*)\.)?[`\"']?([a-zA-Z_][a-zA-Z0-9_]*)[`\"']?\s*=\s*(?:'((?:''|[^'])*)'|\"([^\"]*)\"|(-?\d+(?:\.\d+)?))",
        re.IGNORECASE,
    )

    # Matches col IN (1, 2, 'a')
    IN_CLAUSE_PATTERN: re.Pattern[str] = re.compile(
        r"(?:([a-zA-Z_][a-zA-Z0-9_]*)\.)?[`\"']?([a-zA-Z_][a-zA-Z0-9_]*)[`\"']?\s+IN\s*\(([^)]+)\)",
        re.IGNORECASE,
    )

    IGNORED_TABLES: Set[str] = {
        "sqlite_master",
        "sqlite_sequence",
        "sqlite_temp_master",
        "sqlite_stat1",
        "sqlite_stat4",
    }

    LOW_CARDINALITY_COLUMNS: Set[str] = {
        "status",
        "active",
        "is_active",
        "is_deleted",
        "is_tax_exempt",
        "enabled",
        "currency",
        "tier",
        "role",
        "type",
        "kind",
        "state",
    }

    @classmethod
    def _strip_comments(cls, sql: str) -> str:
        no_block = cls._BLOCK_COMMENT_RE.sub(" ", sql)
        return cls._LINE_COMMENT_RE.sub(" ", no_block)

    @classmethod
    def extract_tables(cls, sql: str) -> List[str]:
        """Returns ordered unique user table names referenced in a SQL statement."""
        if not sql:
            return []
        cleaned = cls._strip_comments(sql)
        # Mask string literals so words like 'from home' inside quotes aren't parsed as tables
        masked = cls._STRING_LITERAL_RE.sub("''", cleaned)
        cte_names = {m.group(1).lower() for m in cls._CTE_NAME_RE.finditer(masked)}
        found: List[str] = []
        for pat in cls.TABLE_PATTERNS:
            for match in pat.finditer(masked):
                tbl = match.group(1)
                low = tbl.lower()
                if low not in cls.IGNORED_TABLES and low not in cte_names and tbl not in found:
                    found.append(tbl)
        return found

    @classmethod
    def extract_conditions(cls, sql: str) -> Dict[str, List[Any]]:
        """Extracts column -> [literal values] filter hints from WHERE/ON/HAVING clauses."""
        hints: Dict[str, List[Any]] = {}
        if not sql:
            return hints

        cleaned = cls._strip_comments(sql)
        # For UPDATE statements, only parse conditions after WHERE so SET col = val isn't treated as a filter
        if re.match(r"^\s*UPDATE\b", cleaned, re.IGNORECASE):
            where_match = re.search(r"\bWHERE\b", cleaned, re.IGNORECASE)
            if not where_match:
                return hints
            clause_sql = cleaned[where_match.start() :]
        else:
            clause_sql = cleaned

        def _add(col: str, val: Any) -> None:
            col_l = col.lower()
            if col_l not in hints:
                hints[col_l] = []
            if val not in hints[col_l]:
                hints[col_l].append(val)

        for match in cls.EQUALITY_PATTERN.finditer(clause_sql):
            _tbl, col, s_val1, s_val2, num_val = match.groups()
            if s_val1 is not None:
                _add(col, s_val1.replace("''", "'"))
            elif s_val2 is not None:
                _add(col, s_val2)
            elif num_val is not None:
                val: Any = int(num_val) if "." not in num_val else float(num_val)
                _add(col, val)

        for match in cls.IN_CLAUSE_PATTERN.finditer(clause_sql):
            _tbl, col, raw_list = match.groups()
            for item in raw_list.split(","):
                tok = item.strip()
                if (tok.startswith("'") and tok.endswith("'")) or (
                    tok.startswith('"') and tok.endswith('"')
                ):
                    _add(col, tok[1:-1].replace("''", "'"))
                elif re.match(r"^-?\d+$", tok):
                    _add(col, int(tok))
                elif re.match(r"^-?\d+\.\d+$", tok):
                    _add(col, float(tok))

        return hints


class SQLiteTracer:
    """Attaches to a sqlite3.Connection to record executed SQL queries and touched tables."""

    _SKIP_PREFIXES = ("PRAGMA", "BEGIN", "COMMIT", "ROLLBACK", "SAVEPOINT", "RELEASE", "EXPLAIN")

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.queries: List[Dict[str, Any]] = []
        self.touched_tables: List[str] = []
        self.condition_hints: Dict[str, List[Any]] = {}

    def trace_callback(self, statement: str) -> None:
        stmt = SQLQueryAnalyzer._strip_comments(statement).strip()
        if not stmt or stmt.upper().startswith(self._SKIP_PREFIXES):
            return
        tables = SQLQueryAnalyzer.extract_tables(stmt)
        conds = SQLQueryAnalyzer.extract_conditions(stmt)
        with self._lock:
            self.queries.append(
                {
                    "timestamp": time.time(),
                    "sql": statement.strip(),
                    "tables": tables,
                    "conditions": conds,
                }
            )
            for t in tables:
                if t not in self.touched_tables:
                    self.touched_tables.append(t)
            for col, vals in conds.items():
                existing = self.condition_hints.setdefault(col, [])
                for v in vals:
                    if v not in existing:
                        existing.append(v)

    def attach(self, conn: sqlite3.Connection) -> None:
        """Registers this tracer on an active sqlite3 Connection."""
        conn.set_trace_callback(self.trace_callback)

    def detach(self, conn: sqlite3.Connection) -> None:
        """Removes the trace callback from a sqlite3 Connection safely."""
        try:
            conn.set_trace_callback(None)
        except sqlite3.ProgrammingError:
            pass

    def reset(self) -> None:
        with self._lock:
            self.queries.clear()
            self.touched_tables.clear()
            self.condition_hints.clear()


class DatabaseSnapshotter:
    """Extracts the minimal set of database tables, schema, and rows touched by a request."""

    _MAX_SQL_VARS = 500

    def __init__(
        self,
        scrubber: Optional[SecretScrubber] = None,
        max_rows_per_table: int = 250,
        small_table_threshold: int = 50,
    ) -> None:
        self.scrubber = scrubber
        self.max_rows_per_table = max_rows_per_table
        self.small_table_threshold = small_table_threshold

    @staticmethod
    def _serialize_cell(val: Any) -> Any:
        if isinstance(val, (bytes, bytearray, memoryview)):
            raw = bytes(val)
            return {"__capsule_bytes_b64__": base64.b64encode(raw).decode("ascii")}
        return val

    @staticmethod
    def _deserialize_cell(val: Any) -> Any:
        if (
            isinstance(val, dict)
            and len(val) == 1
            and "__capsule_bytes_b64__" in val
            and isinstance(val["__capsule_bytes_b64__"], str)
        ):
            return base64.b64decode(val["__capsule_bytes_b64__"].encode("ascii"))
        return val

    @staticmethod
    def extract_request_hints(exchange: Optional[HttpExchange]) -> Dict[str, List[Any]]:
        """Derives candidate entity IDs and lookup keys from an HttpExchange."""
        hints: Dict[str, List[Any]] = {}
        if not exchange:
            return hints

        def _add(k: str, v: Any) -> None:
            if v is None or isinstance(v, (bool, dict, list)):
                return
            k_l = k.lower()
            hints.setdefault(k_l, [])
            if v not in hints[k_l]:
                hints[k_l].append(v)
            if isinstance(v, str) and re.match(r"^\d+$", v):
                iv = int(v)
                if iv not in hints[k_l]:
                    hints[k_l].append(iv)
            # Map common compound request keys like coupon_code -> code
            if k_l.endswith("_code"):
                _add("code", v)

        def _walk_json(obj: Any, parent_key: str = "", depth: int = 0) -> None:
            if depth > 6:
                return
            if isinstance(obj, dict):
                for k, v in obj.items():
                    if isinstance(v, (str, int, float)) and not isinstance(v, bool):
                        _add(str(k), v)
                    elif isinstance(v, (dict, list)):
                        _walk_json(v, parent_key=str(k), depth=depth + 1)
            elif isinstance(obj, list):
                for item in obj[:100]:
                    if isinstance(item, (str, int)) and not isinstance(item, bool):
                        if parent_key:
                            _add(parent_key, item)
                    elif isinstance(item, (dict, list)):
                        _walk_json(item, parent_key=parent_key, depth=depth + 1)

        # 1. Explicit hints recorded on exchange
        for k, vals in (exchange.touched_row_hints or {}).items():
            for v in vals:
                _add(k, v)

        # 2. SQL queries recorded on exchange
        for q_entry in exchange.sql_queries or []:
            sql_text = q_entry.get("sql", "") if isinstance(q_entry, dict) else str(q_entry)
            for k, vals in SQLQueryAnalyzer.extract_conditions(sql_text).items():
                for v in vals:
                    _add(k, v)

        # 3. URL path segments (e.g., /api/orders/1042 or /users/alice/cart)
        segments = [s for s in (exchange.path or "").split("/") if s]
        for i, seg in enumerate(segments):
            if re.match(r"^\d+$", seg):
                iv = int(seg)
                if i > 0:
                    prev = _singularize(segments[i - 1])
                    _add(f"{prev}_id", iv)
                else:
                    _add("id", iv)
            elif len(seg) >= 3 and i > 0 and segments[i - 1].lower() in (
                "users",
                "orders",
                "items",
                "products",
                "carts",
                "customers",
                "accounts",
                "coupons",
                "skus",
            ):
                prev = _singularize(segments[i - 1])
                _add(f"{prev}_id", seg)
                _add("code", seg)
                _add("sku", seg)
                _add("username", seg)

        # 4. Query parameters
        for k, v_list in (exchange.query_params or {}).items():
            for v in v_list:
                _add(k, v)

        # 5. JSON request body fields (recursive up to depth 6)
        if exchange.request_body:
            try:
                parsed = json.loads(exchange.request_body)
                _walk_json(parsed)
            except (json.JSONDecodeError, TypeError, ValueError) as exc:
                _logger.debug("Ignoring non-JSON request body while extracting hints: %s", exc)

        return hints

    @staticmethod
    def _is_high_cardinality_col(col_name: str, pks: List[str]) -> bool:
        col_l = col_name.lower()
        if col_name in pks or col_l in [p.lower() for p in pks]:
            return True
        if col_l in SQLQueryAnalyzer.LOW_CARDINALITY_COLUMNS:
            return False
        return (
            col_l == "id"
            or col_l.endswith("_id")
            or col_l in ("code", "sku", "uuid", "slug", "email", "username")
        )

    @staticmethod
    def _topological_child_first(
        tables: Set[str], table_meta: Dict[str, Dict[str, Any]]
    ) -> List[str]:
        """Orders tables so child tables (referencing parents via FKs) are processed before parents."""
        lower_to_real = {t.lower(): t for t in tables}
        # Edge: child -> parent (child must come before parent)
        parents_of: Dict[str, Set[str]] = {t: set() for t in tables}
        in_degree: Dict[str, int] = {t: 0 for t in tables}
        for child in tables:
            for fk in table_meta[child]["fks"]:
                parent = lower_to_real.get(fk["table"].lower())
                if parent and parent != child and parent not in parents_of[child]:
                    parents_of[child].add(parent)
                    in_degree[parent] += 1

        ready = sorted(t for t, deg in in_degree.items() if deg == 0)
        ordered: List[str] = []
        while ready:
            curr = ready.pop(0)
            ordered.append(curr)
            for parent in sorted(parents_of[curr]):
                in_degree[parent] -= 1
                if in_degree[parent] == 0:
                    ready.append(parent)
                    ready.sort()

        # Append any remaining tables involved in FK cycles deterministically
        for t in sorted(tables):
            if t not in ordered:
                ordered.append(t)
        return ordered

    def _query_in_chunks(
        self,
        cur: sqlite3.Cursor,
        tbl_name: str,
        col_clauses: List[Tuple[str, List[Any]]],
        join_op: str,
    ) -> List[Dict[str, Any]]:
        """Executes SELECT with IN clauses while respecting SQLite max variable limits."""
        q_tbl = _quote_ident(tbl_name)
        seen_rows: List[Dict[str, Any]] = []
        seen_keys: Set[str] = set()

        # Cap each column's candidate list to _MAX_SQL_VARS per query
        if join_op == "OR":
            for col, vals in col_clauses:
                q_col = _quote_ident(col)
                for start in range(0, len(vals), self._MAX_SQL_VARS):
                    chunk = vals[start : start + self._MAX_SQL_VARS]
                    placeholders = ",".join("?" for _ in chunk)
                    remaining = self.max_rows_per_table - len(seen_rows)
                    if remaining <= 0:
                        return seen_rows
                    cur.execute(
                        f"SELECT * FROM {q_tbl} WHERE {q_col} IN ({placeholders}) LIMIT ?",  # noqa: S608
                        (*chunk, remaining),
                    )
                    for r in cur.fetchall():
                        rd = dict(r)
                        rk = json.dumps(rd, sort_keys=True, default=str)
                        if rk not in seen_keys:
                            seen_keys.add(rk)
                            seen_rows.append(rd)
            return seen_rows

        # AND across low-cardinality clauses
        clauses: List[str] = []
        params: List[Any] = []
        for col, vals in col_clauses:
            capped = vals[: self._MAX_SQL_VARS]
            placeholders = ",".join("?" for _ in capped)
            clauses.append(f"{_quote_ident(col)} IN ({placeholders})")
            params.extend(capped)
        if not clauses:
            return []
        where_sql = " AND ".join(clauses)
        cur.execute(
            f"SELECT * FROM {q_tbl} WHERE {where_sql} LIMIT ?",  # noqa: S608
            (*params, self.max_rows_per_table),
        )
        return [dict(r) for r in cur.fetchall()]

    def snapshot_sqlite(
        self,
        db_path: Union[str, Path],
        target_exchange: Optional[HttpExchange] = None,
        window_exchanges: Optional[List[HttpExchange]] = None,
        extra_sql_queries: Optional[List[Dict[str, Any]]] = None,
        redact_db: bool = True,
    ) -> DatabaseSlice:
        """Captures schema and touched rows from a SQLite database file."""
        path_obj = Path(db_path)
        if not path_obj.exists():
            return DatabaseSlice(engine="sqlite3", source_db_path=str(path_obj))

        primary_exchanges: List[HttpExchange] = []
        if target_exchange:
            primary_exchanges.append(target_exchange)
        if window_exchanges:
            for ex in window_exchanges:
                if target_exchange is None or ex.request_id != target_exchange.request_id:
                    primary_exchanges.append(ex)

        executed_queries: List[Dict[str, Any]] = list(extra_sql_queries or [])
        explicit_tables: Set[str] = set()
        combined_hints: Dict[str, List[Any]] = {}

        for ex in primary_exchanges:
            for t in ex.touched_tables or []:
                explicit_tables.add(t)
            for q in ex.sql_queries or []:
                if q not in executed_queries:
                    executed_queries.append(q)
                sql_str = q.get("sql", "") if isinstance(q, dict) else str(q)
                for t in SQLQueryAnalyzer.extract_tables(sql_str):
                    explicit_tables.add(t)
            ex_hints = self.extract_request_hints(ex)
            for k, vals in ex_hints.items():
                target_list = combined_hints.setdefault(k, [])
                for v in vals:
                    if v not in target_list:
                        target_list.append(v)

        for q in executed_queries:
            sql_str = q.get("sql", "") if isinstance(q, dict) else str(q)
            for t in SQLQueryAnalyzer.extract_tables(sql_str):
                explicit_tables.add(t)
            for k, vals in SQLQueryAnalyzer.extract_conditions(sql_str).items():
                target_list = combined_hints.setdefault(k, [])
                for v in vals:
                    if v not in target_list:
                        target_list.append(v)

        explicit_tables_lower = {t.lower() for t in explicit_tables}
        # Percent-encode path for SQLite URI so '?', '#', '%' in paths work reliably
        uri_path = quote(str(path_obj.resolve()), safe="/:")
        conn = sqlite3.connect(f"file:{uri_path}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        try:
            cur = conn.cursor()
            cur.execute(
                "SELECT name, sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            )
            all_tables = [(row["name"], row["sql"]) for row in cur.fetchall() if row["sql"]]

            table_snapshots: Dict[str, DbTableSnapshot] = {}
            total_captured = 0

            table_meta: Dict[str, Dict[str, Any]] = {}
            for tbl_name, create_sql in all_tables:
                q_tbl = _quote_ident(tbl_name)
                cur.execute(f"PRAGMA table_info({q_tbl})")
                info_rows = cur.fetchall()
                cols = [r["name"] for r in info_rows]
                pks = [r["name"] for r in info_rows if r["pk"] > 0]

                cur.execute(
                    "SELECT sql FROM sqlite_master WHERE type='index' AND tbl_name=? AND sql IS NOT NULL",
                    (tbl_name,),
                )
                indexes = [r["sql"] for r in cur.fetchall() if r["sql"]]

                cur.execute(f"PRAGMA foreign_key_list({q_tbl})")
                fks = [
                    {"table": r["table"], "from": r["from"], "to": r["to"] or "id"}
                    for r in cur.fetchall()
                ]

                cur.execute(f"SELECT COUNT(*) AS cnt FROM {q_tbl}")  # noqa: S608
                total_rows = int(cur.fetchone()["cnt"])

                table_meta[tbl_name] = {
                    "create_sql": create_sql,
                    "columns": cols,
                    "pks": pks,
                    "indexes": indexes,
                    "fks": fks,
                    "total_rows": total_rows,
                }

            tables_to_capture: Set[str] = set()
            if explicit_tables_lower:
                for real_t in table_meta:
                    if real_t.lower() in explicit_tables_lower:
                        tables_to_capture.add(real_t)
                added = True
                while added:
                    added = False
                    for t in list(tables_to_capture):
                        for fk in table_meta[t]["fks"]:
                            ref_t = fk["table"].lower()
                            for real_t in table_meta:
                                if real_t.lower() == ref_t and real_t not in tables_to_capture:
                                    tables_to_capture.add(real_t)
                                    added = True
            else:
                tables_to_capture = set(table_meta.keys())

            ordered_tables = self._topological_child_first(tables_to_capture, table_meta)
            # Track table-specific propagated FK values: (table_lower, col_lower) -> [vals]
            fk_propagated: Dict[Tuple[str, str], List[Any]] = {}

            captured_raw_by_table: Dict[str, Tuple[List[Dict[str, Any]], str]] = {}
            for tbl_name in ordered_tables:
                meta = table_meta[tbl_name]
                cols = meta["columns"]
                pks = meta["pks"]
                total_rows = meta["total_rows"]
                matched_rows: List[Dict[str, Any]] = []
                capture_reason = "touched_by_request"

                high_card_clauses: List[Tuple[str, List[Any]]] = []
                low_card_clauses: List[Tuple[str, List[Any]]] = []
                tbl_singular = _singularize(tbl_name)

                for col in cols:
                    col_l = col.lower()
                    candidate_values: List[Any] = []

                    # 1. Exact FK-propagated values targeting (tbl_name, col)
                    for fv in fk_propagated.get((tbl_name.lower(), col_l), []):
                        if fv not in candidate_values:
                            candidate_values.append(fv)

                    # 2. Request / SQL hints
                    if col_l == "id":
                        for hint_key in (f"{tbl_singular}_id", "id"):
                            for hv in combined_hints.get(hint_key, []):
                                if hv not in candidate_values:
                                    candidate_values.append(hv)
                    elif col_l in combined_hints:
                        for hv in combined_hints[col_l]:
                            if hv not in candidate_values:
                                candidate_values.append(hv)

                    if candidate_values:
                        if self._is_high_cardinality_col(col, pks):
                            high_card_clauses.append((col, candidate_values))
                        else:
                            low_card_clauses.append((col, candidate_values))

                if high_card_clauses:
                    matched_rows = self._query_in_chunks(cur, tbl_name, high_card_clauses, "OR")
                    capture_reason = "matched_request_keys"
                elif low_card_clauses:
                    matched_rows = self._query_in_chunks(cur, tbl_name, low_card_clauses, "AND")
                    capture_reason = "matched_filter_conditions"

                if not matched_rows and (
                    tbl_name.lower() in explicit_tables_lower
                    or total_rows <= self.small_table_threshold
                ):
                    cur.execute(
                        f"SELECT * FROM {_quote_ident(tbl_name)} LIMIT ?",  # noqa: S608
                        (self.max_rows_per_table,),
                    )
                    matched_rows = [dict(r) for r in cur.fetchall()]
                    capture_reason = (
                        "explicitly_queried_table"
                        if tbl_name.lower() in explicit_tables_lower
                        else "small_reference_table"
                    )

                # Propagate foreign keys using the actual referenced (table, column)
                for row_dict in matched_rows:
                    for fk in meta["fks"]:
                        fk_val = row_dict.get(fk["from"])
                        if fk_val is not None:
                            ref_key = (fk["table"].lower(), fk["to"].lower())
                            fk_list = fk_propagated.setdefault(ref_key, [])
                            if fk_val not in fk_list:
                                fk_list.append(fk_val)

                captured_raw_by_table[tbl_name] = (matched_rows, capture_reason)

            for tbl_name in sorted(captured_raw_by_table.keys()):
                meta = table_meta[tbl_name]
                matched_rows, capture_reason = captured_raw_by_table[tbl_name]
                serialized_rows: List[Dict[str, Any]] = []
                for row_dict in matched_rows:
                    clean_row: Dict[str, Any] = {}
                    for k, v in row_dict.items():
                        cell_val = self._serialize_cell(v)
                        if redact_db and self.scrubber:
                            if self.scrubber.is_sensitive_key(k, cell_val) and cell_val is not None:
                                self.scrubber.record_redaction(f"db.{tbl_name}.{k}")
                                clean_row[k] = self.scrubber.make_placeholder(
                                    str(cell_val), "DB_SECRET"
                                )
                            elif isinstance(cell_val, str):
                                clean_row[k] = self.scrubber.scrub_string(
                                    cell_val, key_hint=f"db.{tbl_name}.{k}"
                                )
                            else:
                                clean_row[k] = cell_val
                        else:
                            clean_row[k] = cell_val
                    serialized_rows.append(clean_row)

                table_snapshots[tbl_name] = DbTableSnapshot(
                    table_name=tbl_name,
                    create_sql=meta["create_sql"],
                    columns=meta["columns"],
                    primary_keys=meta["pks"],
                    indexes_sql=meta["indexes"],
                    rows=serialized_rows,
                    total_rows_in_db=meta["total_rows"],
                    capture_reason=capture_reason,
                )
                total_captured += len(serialized_rows)

            return DatabaseSlice(
                engine="sqlite3",
                source_db_path=path_obj.name,
                tables=table_snapshots,
                executed_queries=executed_queries,
                total_captured_rows=total_captured,
            )
        finally:
            conn.close()


class DatabaseReplayer:
    """Reconstructs an isolated SQLite database from a captured DatabaseSlice."""

    _SAFE_CREATE_TABLE_RE = re.compile(r"^\s*CREATE\s+(?:TEMP(?:ORARY)?\s+)?TABLE\b", re.IGNORECASE)
    _SAFE_CREATE_INDEX_RE = re.compile(r"^\s*CREATE\s+(?:UNIQUE\s+)?INDEX\b", re.IGNORECASE)

    @classmethod
    def _validate_ddl(cls, sql: str, pattern: re.Pattern[str], label: str) -> None:
        cleaned = SQLQueryAnalyzer._strip_comments(sql).strip().rstrip(";")
        if not pattern.match(cleaned):
            raise CapsuleReplayError(f"Refusing to execute unsafe {label} DDL: {sql[:80]!r}")
        # Disallow multi-statement injection outside string literals
        masked = SQLQueryAnalyzer._STRING_LITERAL_RE.sub("''", cleaned)
        if ";" in masked:
            raise CapsuleReplayError(f"Refusing to execute multi-statement {label} DDL")

    @classmethod
    def materialize_sqlite(
        cls, db_slice: DatabaseSlice, target_db_path: Union[str, Path]
    ) -> Dict[str, Any]:
        """Creates a fresh SQLite database populated with the exact captured schema and rows."""
        out_path = Path(target_db_path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        if out_path.exists():
            out_path.unlink()

        conn = sqlite3.connect(str(out_path))
        inserted_counts: Dict[str, int] = {}
        index_errors: List[str] = []
        try:
            cur = conn.cursor()
            cur.execute("PRAGMA foreign_keys = OFF;")

            for tbl_name, snap in db_slice.tables.items():
                if snap.create_sql:
                    cls._validate_ddl(snap.create_sql, cls._SAFE_CREATE_TABLE_RE, "table")
                    cur.execute(snap.create_sql)

                count = 0
                q_tbl = _quote_ident(tbl_name)
                for row in snap.rows:
                    if not row:
                        continue
                    cols = list(row.keys())
                    col_list_sql = ", ".join(_quote_ident(c) for c in cols)
                    placeholders = ", ".join("?" for _ in cols)
                    values = [
                        DatabaseSnapshotter._deserialize_cell(row[c]) for c in cols
                    ]
                    insert_sql = (
                        f"INSERT OR REPLACE INTO {q_tbl} ({col_list_sql}) VALUES ({placeholders})"  # noqa: S608
                    )
                    cur.execute(insert_sql, values)
                    count += 1
                inserted_counts[tbl_name] = count

                # Create indexes after bulk insertion for performance
                for idx_sql in snap.indexes_sql:
                    if idx_sql:
                        cls._validate_ddl(idx_sql, cls._SAFE_CREATE_INDEX_RE, "index")
                        try:
                            cur.execute(idx_sql)
                        except sqlite3.OperationalError as exc:
                            index_errors.append(f"{tbl_name}: {exc}")

            cur.execute("PRAGMA foreign_keys = ON;")
            conn.commit()
            return {
                "db_path": str(out_path.resolve()),
                "tables_created": len(db_slice.tables),
                "rows_inserted_by_table": inserted_counts,
                "total_rows_inserted": sum(inserted_counts.values()),
                "index_errors": index_errors,
            }
        finally:
            conn.close()
