"""Database query tracer, touched-row extractor, and sandbox database reconstructor."""

from __future__ import annotations

import base64
import json
from pathlib import Path
import re
import sqlite3
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple, Union

from .models import DatabaseSlice, DbTableSnapshot, HttpExchange
from .redactor import SecretScrubber


class SQLQueryAnalyzer:
    """Extracts touched tables and column/value filter hints from SQL statements."""

    TABLE_PATTERNS: Tuple[re.Pattern[str], ...] = (
        re.compile(r"\bFROM\s+[`\"'\[]?([a-zA-Z_][a-zA-Z0-9_]*)[`\"'\]]?", re.IGNORECASE),
        re.compile(r"\bJOIN\s+[`\"'\[]?([a-zA-Z_][a-zA-Z0-9_]*)[`\"'\]]?", re.IGNORECASE),
        re.compile(r"\bINTO\s+[`\"'\[]?([a-zA-Z_][a-zA-Z0-9_]*)[`\"'\]]?", re.IGNORECASE),
        re.compile(r"\bUPDATE\s+[`\"'\[]?([a-zA-Z_][a-zA-Z0-9_]*)[`\"'\]]?", re.IGNORECASE),
        re.compile(r"\bDELETE\s+FROM\s+[`\"'\[]?([a-zA-Z_][a-zA-Z0-9_]*)[`\"'\]]?", re.IGNORECASE),
        re.compile(r"\bTABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?[`\"'\[]?([a-zA-Z_][a-zA-Z0-9_]*)[`\"'\]]?", re.IGNORECASE),
        re.compile(r"\bREPLACE\s+INTO\s+[`\"'\[]?([a-zA-Z_][a-zA-Z0-9_]*)[`\"'\]]?", re.IGNORECASE),
    )

    LIKE_PATTERN: re.Pattern[str] = re.compile(
        r"(?:([a-zA-Z_][a-zA-Z0-9_]*)\.)?[`\"']?([a-zA-Z_][a-zA-Z0-9_]*)[`\"']?\s+LIKE\s+'([^']*)'",
        re.IGNORECASE,
    )
    BETWEEN_PATTERN: re.Pattern[str] = re.compile(
        r"(?:([a-zA-Z_][a-zA-Z0-9_]*)\.)?[`\"']?([a-zA-Z_][a-zA-Z0-9_]*)[`\"']?\s+BETWEEN\s+(-?\d+(?:\.\d+)?)\s+AND\s+(-?\d+(?:\.\d+)?)",
        re.IGNORECASE,
    )

    # Matches col = 'val', col = 123, table.col = 'val'
    EQUALITY_PATTERN: re.Pattern[str] = re.compile(
        r"(?:([a-zA-Z_][a-zA-Z0-9_]*)\.)?[`\"']?([a-zA-Z_][a-zA-Z0-9_]*)[`\"']?\s*=\s*(?:'([^']*)'|\"([^\"]*)\"|(-?\d+(?:\.\d+)?))",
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
    def extract_tables(cls, sql: str) -> List[str]:
        """Returns ordered unique user table names referenced in a SQL statement."""
        if not sql:
            return []
        found: List[str] = []
        for pat in cls.TABLE_PATTERNS:
            for match in pat.finditer(sql):
                tbl = match.group(1)
                if tbl.lower() not in cls.IGNORED_TABLES and tbl not in found:
                    found.append(tbl)
        return found

    @classmethod
    def extract_conditions(cls, sql: str) -> Dict[str, List[Any]]:
        """Extracts column -> [literal values] filter hints from WHERE/ON/VALUES clauses."""
        hints: Dict[str, List[Any]] = {}
        if not sql:
            return hints

        def _add(col: str, val: Any) -> None:
            col_l = col.lower()
            if col_l not in hints:
                hints[col_l] = []
            if val not in hints[col_l]:
                hints[col_l].append(val)

        for match in cls.EQUALITY_PATTERN.finditer(sql):
            _tbl, col, s_val1, s_val2, num_val = match.groups()
            if s_val1 is not None:
                _add(col, s_val1)
            elif s_val2 is not None:
                _add(col, s_val2)
            elif num_val is not None:
                val: Any = int(num_val) if "." not in num_val else float(num_val)
                _add(col, val)

        for match in cls.IN_CLAUSE_PATTERN.finditer(sql):
            _tbl, col, raw_list = match.groups()
            for item in raw_list.split(","):
                tok = item.strip()
                if (tok.startswith("'") and tok.endswith("'")) or (
                    tok.startswith('"') and tok.endswith('"')
                ):
                    _add(col, tok[1:-1])
                elif re.match(r"^-?\d+$", tok):
                    _add(col, int(tok))
                elif re.match(r"^-?\d+\.\d+$", tok):
                    _add(col, float(tok))

        for match in cls.LIKE_PATTERN.finditer(sql):
            _tbl, col, raw_pat = match.groups()
            cleaned_pat = raw_pat.strip("%_")
            if cleaned_pat:
                _add(col, cleaned_pat)

        for match in cls.BETWEEN_PATTERN.finditer(sql):
            _tbl, col, low_s, high_s = match.groups()
            low_v: Any = int(low_s) if "." not in low_s else float(low_s)
            high_v: Any = int(high_s) if "." not in high_s else float(high_s)
            _add(col, low_v)
            _add(col, high_v)

        return hints


class SQLiteTracer:
    """Attaches to a sqlite3.Connection to record executed SQL queries and touched tables."""

    def __init__(self) -> None:
        self.queries: List[Dict[str, Any]] = []
        self.touched_tables: List[str] = []
        self.condition_hints: Dict[str, List[Any]] = {}

    def trace_callback(self, statement: str) -> None:
        stmt = statement.strip()
        if not stmt or stmt.upper().startswith(("PRAGMA", "BEGIN", "COMMIT", "ROLLBACK")):
            return
        tables = SQLQueryAnalyzer.extract_tables(stmt)
        conds = SQLQueryAnalyzer.extract_conditions(stmt)
        self.queries.append(
            {
                "timestamp": time.time(),
                "sql": stmt,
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
        """Removes the trace callback from a sqlite3 Connection."""
        conn.set_trace_callback(None)

    def reset(self) -> None:
        self.queries.clear()
        self.touched_tables.clear()
        self.condition_hints.clear()


class DatabaseSnapshotter:
    """Extracts the minimal set of database tables, schema, and rows touched by a request."""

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
        if isinstance(val, bytes):
            return {"__capsule_bytes_b64__": base64.b64encode(val).decode("ascii")}
        return val

    @staticmethod
    def _deserialize_cell(val: Any) -> Any:
        if isinstance(val, dict) and "__capsule_bytes_b64__" in val:
            return base64.b64decode(val["__capsule_bytes_b64__"].encode("ascii"))
        return val

    @staticmethod
    def extract_request_hints(exchange: Optional[HttpExchange]) -> Dict[str, List[Any]]:
        """Derives candidate entity IDs and lookup keys from an HttpExchange."""
        hints: Dict[str, List[Any]] = {}
        if not exchange:
            return hints

        def _add(k: str, v: Any) -> None:
            if v is None or isinstance(v, (dict, list)):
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

        # 1. Explicit hints recorded on exchange
        for k, vals in (exchange.touched_row_Hints or {}).items():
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
                    prev = segments[i - 1].lower().rstrip("s")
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
                prev = segments[i - 1].lower().rstrip("s")
                _add(f"{prev}_id", seg)
                _add("code", seg)
                _add("sku", seg)
                _add("username", seg)

        # 4. Query parameters
        for k, v_list in (exchange.query_params or {}).items():
            for v in v_list:
                _add(k, v)

        # 4b. Form-urlencoded body (classic Django/Flask/HTML forms)
        if exchange.request_body and "application/x-www-form-urlencoded" in (exchange.request_content_type or "").lower():
            from urllib.parse import parse_qs as _parse_qs
            for k, v_list in _parse_qs(exchange.request_body, keep_blank_values=False).items():
                for v in v_list:
                    _add(k, v)

        # 5. JSON request body fields
        if exchange.request_body:
            try:
                parsed = json.loads(exchange.request_body)
                if isinstance(parsed, dict):
                    for k, v in parsed.items():
                        if isinstance(v, (str, int, float)):
                            _add(k, v)
                        elif isinstance(v, list):
                            for item in v:
                                if isinstance(item, dict):
                                    for ik, iv in item.items():
                                        if isinstance(iv, (str, int, float)):
                                            _add(ik, iv)
                                elif isinstance(item, (str, int)):
                                    _add(k, item)
            except Exception:
                pass

        return hints

    @staticmethod
    def _is_high_cardinality_col(col_name: str, pks: List[str]) -> bool:
        col_l = col_name.lower()
        if col_name in pks or col_l in [p.lower() for p in pks]:
            return True
        if col_l in SQLQueryAnalyzer.LOW_CARDINALITY_COLUMNS:
            return False
        if (
            col_l == "id"
            or col_l.endswith("_id")
            or col_l in ("code", "sku", "uuid", "slug", "email", "username")
        ):
            return True
        return False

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

        # When a specific target_exchange is available (e.g. --last-error), scope DB extraction to its queries + hints first
        primary_exchanges: List[HttpExchange] = []
        if target_exchange:
            primary_exchanges.append(target_exchange)
        elif window_exchanges:
            primary_exchanges.extend(window_exchanges)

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

        conn = sqlite3.connect(f"file:{path_obj.resolve()}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        try:
            cur = conn.cursor()
            cur.execute(
                "SELECT name, sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            )
            all_tables = [(row["name"], row["sql"]) for row in cur.fetchall() if row["sql"]]

            table_snapshots: Dict[str, DbTableSnapshot] = {}
            total_captured = 0

            # First pass: inspect columns, PKs, indexes, and foreign keys for each table
            table_meta: Dict[str, Dict[str, Any]] = {}
            for tbl_name, create_sql in all_tables:
                cur.execute(f'PRAGMA table_info("{tbl_name}")')
                info_rows = cur.fetchall()
                cols = [r["name"] for r in info_rows]
                pks = [r["name"] for r in info_rows if r["pk"] > 0]

                cur.execute(
                    "SELECT sql FROM sqlite_master WHERE type='index' AND tbl_name=? AND sql IS NOT NULL",
                    (tbl_name,),
                )
                indexes = [r["sql"] for r in cur.fetchall() if r["sql"]]

                cur.execute(f'PRAGMA foreign_key_list("{tbl_name}")')
                fks = [
                    {"table": r["table"], "from": r["from"], "to": r["to"]}
                    for r in cur.fetchall()
                ]

                cur.execute(f'SELECT COUNT(*) AS cnt FROM "{tbl_name}"')
                total_rows = int(cur.fetchone()["cnt"])

                table_meta[tbl_name] = {
                    "create_sql": create_sql,
                    "columns": cols,
                    "pks": pks,
                    "indexes": indexes,
                    "fks": fks,
                    "total_rows": total_rows,
                }

            # Determine which tables to capture
            tables_to_capture: Set[str] = set()
            if explicit_tables:
                for t in explicit_tables:
                    for real_t in table_meta:
                        if real_t.lower() == t.lower():
                            tables_to_capture.add(real_t)
                added = True
                while added:
                    added = False
                    for t in list(tables_to_capture):
                        for fk in table_meta[t]["fks"]:
                            ref_t = fk["table"]
                            for real_t in table_meta:
                                if real_t.lower() == ref_t.lower() and real_t not in tables_to_capture:
                                    tables_to_capture.add(real_t)
                                    added = True
            else:
                tables_to_capture = set(table_meta.keys())

            # Order tables so child tables (with FKs) are queried first, propagating exact FK values to parent tables
            ordered_tables = sorted(
                tables_to_capture,
                key=lambda t: (-len(table_meta[t]["fks"]), t),
            )

            captured_raw_by_table: Dict[str, Tuple[List[Dict[str, Any]], str]] = {}
            for tbl_name in ordered_tables:
                meta = table_meta[tbl_name]
                cols = meta["columns"]
                pks = meta["pks"]
                total_rows = meta["total_rows"]
                matched_rows: List[Dict[str, Any]] = []
                capture_reason = "touched_by_request"

                high_card_clauses: List[str] = []
                high_card_params: List[Any] = []
                low_card_clauses: List[str] = []
                low_card_params: List[Any] = []
                tbl_singular = tbl_name.lower().rstrip("s")

                for col in cols:
                    col_l = col.lower()
                    candidate_values: List[Any] = []
                    if col_l == "id":
                        # For a table's primary `id` column, prefer `<table_singular>_id` if present
                        if f"{tbl_singular}_id" in combined_hints:
                            candidate_values.extend(combined_hints[f"{tbl_singular}_id"])
                        elif "id" in combined_hints:
                            candidate_values.extend(combined_hints["id"])
                    elif col_l in combined_hints:
                        candidate_values.extend(combined_hints[col_l])

                    if candidate_values:
                        placeholders = ",".join("?" for _ in candidate_values)
                        clause = f'"{col}" IN ({placeholders})'
                        if self._is_high_cardinality_col(col, pks):
                            high_card_clauses.append(clause)
                            high_card_params.extend(candidate_values)
                        else:
                            low_card_clauses.append(clause)
                            low_card_params.extend(candidate_values)

                # Prefer high-cardinality identifier predicates; only use low-cardinality as an AND filter or fallback
                if high_card_clauses:
                    where_sql = "(" + " OR ".join(high_card_clauses) + ")"
                    params = list(high_card_params)
                    query = f'SELECT * FROM "{tbl_name}" WHERE {where_sql} LIMIT ?'
                    cur.execute(query, (*params, self.max_rows_per_table))
                    matched_rows = [dict(r) for r in cur.fetchall()]
                    capture_reason = "matched_request_keys"
                elif low_card_clauses:
                    where_sql = " AND ".join(low_card_clauses)
                    params = list(low_card_params)
                    query = f'SELECT * FROM "{tbl_name}" WHERE {where_sql} LIMIT ?'
                    cur.execute(query, (*params, self.max_rows_per_table))
                    matched_rows = [dict(r) for r in cur.fetchall()]
                    capture_reason = "matched_filter_conditions"

                if not matched_rows and (
                    tbl_name in explicit_tables or total_rows <= self.small_table_threshold
                ):
                    cur.execute(
                        f'SELECT * FROM "{tbl_name}" LIMIT ?', (self.max_rows_per_table,)
                    )
                    matched_rows = [dict(r) for r in cur.fetchall()]
                    capture_reason = (
                        "explicitly_queried_table"
                        if tbl_name in explicit_tables
                        else "small_reference_table"
                    )

                # Propagate foreign keys from matched rows so parent tables match exact referenced IDs
                for row_dict in matched_rows:
                    for fk in meta["fks"]:
                        fk_val = row_dict.get(fk["from"])
                        if fk_val is not None:
                            ref_tbl_singular = fk["table"].lower().rstrip("s")
                            fk_list = combined_hints.setdefault(f"{ref_tbl_singular}_id", [])
                            if fk_val not in fk_list:
                                fk_list.append(fk_val)

                captured_raw_by_table[tbl_name] = (matched_rows, capture_reason)

            # Final pass: sort tables alphabetically, scrub secrets, and build DbTableSnapshot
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
                                self.scrubber._record_redaction(f"db.{tbl_name}.{k}")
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
        try:
            cur = conn.cursor()
            cur.execute("PRAGMA foreign_keys = OFF;")

            for tbl_name, snap in db_slice.tables.items():
                if snap.create_sql:
                    cur.execute(snap.create_sql)
                for idx_sql in snap.indexes_sql:
                    if idx_sql:
                        try:
                            cur.execute(idx_sql)
                        except sqlite3.OperationalError:
                            pass

                count = 0
                for row in snap.rows:
                    if not row:
                        continue
                    cols = list(row.keys())
                    col_list_sql = ", ".join(f'"{c}"' for c in cols)
                    placeholders = ", ".join("?" for _ in cols)
                    values = [
                        DatabaseSnapshotter._deserialize_cell(row[c]) for c in cols
                    ]
                    insert_sql = (
                        f'INSERT OR REPLACE INTO "{tbl_name}" ({col_list_sql}) VALUES ({placeholders})'
                    )
                    cur.execute(insert_sql, values)
                    count += 1
                inserted_counts[tbl_name] = count

            conn.commit()
            return {
                "db_path": str(out_path.resolve()),
                "tables_created": len(db_slice.tables),
                "rows_inserted_by_table": inserted_counts,
                "total_rows_inserted": sum(inserted_counts.values()),
            }
        finally:
            conn.close()
