"""Unified read-only database adapters for SQLite, PostgreSQL, and MySQL."""

from __future__ import annotations

import os
import sqlite3
from abc import ABC, abstractmethod
from decimal import Decimal
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlparse


def _normalize_cell(value: Any) -> Any:
    """Convert backend-specific scalar types cleanly while preserving string formatting."""
    if isinstance(value, Decimal):
        return float(value)
    if isinstance(value, (bytes, bytearray)):
        return value.decode("utf-8", errors="replace")
    return value


class DatabaseAdapter(ABC):
    """Abstract database adapter enforcing read-only access and consistent quoting."""

    dialect: str

    @abstractmethod
    def quote_ident(self, identifier: str) -> str:
        """Quote a table or column identifier safely for the target SQL dialect."""

    @abstractmethod
    def list_tables(self) -> List[str]:
        """Return user table names in the database."""

    @abstractmethod
    def get_table_columns(self, table: str) -> List[Dict[str, Any]]:
        """Return column metadata preserving exact case."""

    @abstractmethod
    def get_row_count(self, table: str) -> int:
        """Return exact row count for a table."""

    @abstractmethod
    def sample_rows(self, table: str, limit: int = 120) -> List[Dict[str, Any]]:
        """Return stratified sample rows from the table."""

    @abstractmethod
    def sample_non_null_column(
        self, table: str, column: str, limit: int = 25
    ) -> List[Any]:
        """Return up to `limit` non-null values for a specific column."""

    @abstractmethod
    def execute_select(
        self, sql: str, params: Optional[Sequence[Any]] = None
    ) -> Tuple[List[str], List[Dict[str, Any]]]:
        """Execute a validated SELECT query and return (columns, row_dicts)."""

    @abstractmethod
    def close(self) -> None:
        """Close underlying database connections."""

    def __enter__(self) -> "DatabaseAdapter":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


class SQLiteAdapter(DatabaseAdapter):
    """Read-only SQLite adapter using URI mode=ro and PRAGMA query_only."""

    dialect = "sqlite"

    def __init__(self, db_path: str, read_only: bool = True) -> None:
        self.db_path = db_path
        self.read_only = read_only
        resolved = Path(db_path).resolve()
        if read_only:
            if not resolved.exists():
                raise FileNotFoundError(f"SQLite database not found: {resolved}")
            uri = f"file:{resolved}?mode=ro"
            self.conn = sqlite3.connect(uri, uri=True, check_same_thread=False)
            self.conn.execute("PRAGMA query_only = ON;")
        else:
            self.conn = sqlite3.connect(str(resolved), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row

    def quote_ident(self, identifier: str) -> str:
        escaped = identifier.replace("`", "``")
        return f"`{escaped}`"

    def list_tables(self) -> List[str]:
        rows = self.conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' "
            "AND name NOT LIKE 'sqlite_%' ORDER BY name;"
        ).fetchall()
        return [str(r[0]) for r in rows]

    def get_table_columns(self, table: str) -> List[Dict[str, Any]]:
        qt = self.quote_ident(table)
        rows = self.conn.execute(f"PRAGMA table_info({qt});").fetchall()
        return [
            {
                "name": str(r["name"]),
                "type": str(r["type"] or "TEXT"),
                "nullable": not bool(r["notnull"]),
                "primary_key": bool(r["pk"]),
            }
            for r in rows
        ]

    def get_row_count(self, table: str) -> int:
        qt = self.quote_ident(table)
        row = self.conn.execute(f"SELECT COUNT(*) FROM {qt};").fetchone()
        return int(row[0]) if row else 0

    def sample_rows(self, table: str, limit: int = 120) -> List[Dict[str, Any]]:
        qt = self.quote_ident(table)
        total = self.get_row_count(table)
        if total == 0:
            return []
        if total <= limit:
            cur = self.conn.execute(f"SELECT * FROM {qt};")
            return [{k: _normalize_cell(r[k]) for k in r.keys()} for r in cur.fetchall()]

        # Stratified 3-slice sampling (start, middle, end) for large tables
        slice_size = max(1, limit // 3)
        offsets = [0, max(0, (total // 2) - (slice_size // 2)), max(0, total - slice_size)]
        results: List[Dict[str, Any]] = []
        seen_keys = set()
        for off in offsets:
            cur = self.conn.execute(
                f"SELECT * FROM {qt} LIMIT ? OFFSET ?;", (slice_size, off)
            )
            for row in cur.fetchall():
                d = {k: _normalize_cell(row[k]) for k in row.keys()}
                marker = tuple(d.items())
                if marker not in seen_keys:
                    seen_keys.add(marker)
                    results.append(d)
        return results[:limit]

    def sample_non_null_column(
        self, table: str, column: str, limit: int = 25
    ) -> List[Any]:
        qt = self.quote_ident(table)
        qc = self.quote_ident(column)
        cur = self.conn.execute(
            f"SELECT {qc} FROM {qt} WHERE {qc} IS NOT NULL LIMIT ?;", (limit,)
        )
        return [_normalize_cell(r[0]) for r in cur.fetchall()]

    def execute_select(
        self, sql: str, params: Optional[Sequence[Any]] = None
    ) -> Tuple[List[str], List[Dict[str, Any]]]:
        cur = self.conn.execute(sql, tuple(params or ()))
        columns = [desc[0] for desc in (cur.description or [])]
        rows = []
        for raw in cur.fetchall():
            row_dict = {}
            for idx, col in enumerate(columns):
                row_dict[col] = _normalize_cell(raw[idx])
            rows.append(row_dict)
        return columns, rows

    def close(self) -> None:
        self.conn.close()


class PostgresAdapter(DatabaseAdapter):
    """Read-only PostgreSQL adapter using psycopg v3."""

    dialect = "postgres"

    def __init__(self, dsn: str, read_only: bool = True) -> None:
        try:
            import psycopg  # type: ignore
            from psycopg.rows import dict_row  # type: ignore
        except ImportError as exc:
            raise RuntimeError(
                "psycopg is required for PostgreSQL connections. Install `psycopg[binary]`."
            ) from exc

        self._dict_row = dict_row
        self.conn = psycopg.connect(dsn, autocommit=True)
        if read_only:
            with self.conn.cursor() as cur:
                cur.execute("SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY;")
                cur.execute("SET client_encoding = 'UTF8';")

    def quote_ident(self, identifier: str) -> str:
        escaped = identifier.replace('"', '""')
        return f'"{escaped}"'

    def list_tables(self) -> List[str]:
        with self.conn.cursor() as cur:
            cur.execute(
                "SELECT table_name FROM information_schema.tables "
                "WHERE table_schema = 'public' AND table_type = 'BASE TABLE' "
                "ORDER BY table_name;"
            )
            return [str(r[0]) for r in cur.fetchall()]

    def get_table_columns(self, table: str) -> List[Dict[str, Any]]:
        with self.conn.cursor() as cur:
            cur.execute(
                """
                SELECT
                    c.column_name,
                    c.data_type,
                    c.is_nullable,
                    COALESCE((
                        SELECT TRUE
                        FROM information_schema.table_constraints tc
                        JOIN information_schema.key_column_usage kcu
                          ON tc.constraint_name = kcu.constraint_name
                         AND tc.table_schema = kcu.table_schema
                        WHERE tc.constraint_type = 'PRIMARY KEY'
                          AND tc.table_schema = 'public'
                          AND tc.table_name = c.table_name
                          AND kcu.column_name = c.column_name
                        LIMIT 1
                    ), FALSE) AS is_pk
                FROM information_schema.columns c
                WHERE c.table_schema = 'public' AND c.table_name = %s
                ORDER BY c.ordinal_position;
                """,
                (table,),
            )
            return [
                {
                    "name": str(r[0]),
                    "type": str(r[1]),
                    "nullable": str(r[2]).upper() == "YES",
                    "primary_key": bool(r[3]),
                }
                for r in cur.fetchall()
            ]

    def get_row_count(self, table: str) -> int:
        qt = self.quote_ident(table)
        with self.conn.cursor() as cur:
            cur.execute(f"SELECT COUNT(*) FROM {qt};")
            row = cur.fetchone()
            return int(row[0]) if row else 0

    def sample_rows(self, table: str, limit: int = 120) -> List[Dict[str, Any]]:
        qt = self.quote_ident(table)
        total = self.get_row_count(table)
        if total == 0:
            return []
        slice_size = max(1, limit // 3) if total > limit else limit
        offsets = [0] if total <= limit else [0, max(0, total // 2 - slice_size // 2), max(0, total - slice_size)]
        results: List[Dict[str, Any]] = []
        with self.conn.cursor(row_factory=self._dict_row) as cur:
            for off in offsets:
                cur.execute(f"SELECT * FROM {qt} LIMIT %s OFFSET %s;", (slice_size, off))
                for r in cur.fetchall():
                    results.append({k: _normalize_cell(v) for k, v in r.items()})
        return results[:limit]

    def sample_non_null_column(
        self, table: str, column: str, limit: int = 25
    ) -> List[Any]:
        qt = self.quote_ident(table)
        qc = self.quote_ident(column)
        with self.conn.cursor() as cur:
            cur.execute(
                f"SELECT {qc} FROM {qt} WHERE {qc} IS NOT NULL LIMIT %s;", (limit,)
            )
            return [_normalize_cell(r[0]) for r in cur.fetchall()]

    def execute_select(
        self, sql: str, params: Optional[Sequence[Any]] = None
    ) -> Tuple[List[str], List[Dict[str, Any]]]:
        with self.conn.cursor() as cur:
            cur.execute(sql, tuple(params or ()))
            columns = [desc.name for desc in (cur.description or [])]
            rows = []
            for raw in cur.fetchall():
                rows.append(
                    {col: _normalize_cell(raw[idx]) for idx, col in enumerate(columns)}
                )
            return columns, rows

    def close(self) -> None:
        self.conn.close()


class MySQLAdapter(DatabaseAdapter):
    """Read-only MySQL adapter using pymysql with utf8mb4."""

    dialect = "mysql"

    def __init__(self, dsn: str, read_only: bool = True) -> None:
        try:
            import pymysql  # type: ignore
            from pymysql.cursors import DictCursor  # type: ignore
        except ImportError as exc:
            raise RuntimeError(
                "pymysql is required for MySQL connections. Install `pymysql`."
            ) from exc

        parsed = urlparse(dsn)
        self._dict_cursor = DictCursor
        self.database = parsed.path.lstrip("/") or "saffron_bank"
        self.conn = pymysql.connect(
            host=parsed.hostname or "127.0.0.1",
            port=parsed.port or 3306,
            user=parsed.username or "saffron",
            password=parsed.password or "",
            database=self.database,
            charset="utf8mb4",
            autocommit=True,
        )
        if read_only:
            with self.conn.cursor() as cur:
                cur.execute("SET SESSION TRANSACTION READ ONLY;")

    def quote_ident(self, identifier: str) -> str:
        escaped = identifier.replace("`", "``")
        return f"`{escaped}`"

    def list_tables(self) -> List[str]:
        with self.conn.cursor() as cur:
            cur.execute(
                "SELECT TABLE_NAME FROM information_schema.TABLES "
                "WHERE TABLE_SCHEMA = %s AND TABLE_TYPE = 'BASE TABLE' "
                "ORDER BY TABLE_NAME;",
                (self.database,),
            )
            return [str(r[0]) for r in cur.fetchall()]

    def get_table_columns(self, table: str) -> List[Dict[str, Any]]:
        with self.conn.cursor() as cur:
            cur.execute(
                """
                SELECT COLUMN_NAME, DATA_TYPE, IS_NULLABLE, COLUMN_KEY
                FROM information_schema.COLUMNS
                WHERE TABLE_SCHEMA = %s AND TABLE_NAME = %s
                ORDER BY ORDINAL_POSITION;
                """,
                (self.database, table),
            )
            return [
                {
                    "name": str(r[0]),
                    "type": str(r[1]),
                    "nullable": str(r[2]).upper() == "YES",
                    "primary_key": str(r[3]).upper() == "PRI",
                }
                for r in cur.fetchall()
            ]

    def get_row_count(self, table: str) -> int:
        qt = self.quote_ident(table)
        with self.conn.cursor() as cur:
            cur.execute(f"SELECT COUNT(*) FROM {qt};")
            row = cur.fetchone()
            return int(row[0]) if row else 0

    def sample_rows(self, table: str, limit: int = 120) -> List[Dict[str, Any]]:
        qt = self.quote_ident(table)
        total = self.get_row_count(table)
        if total == 0:
            return []
        slice_size = max(1, limit // 3) if total > limit else limit
        offsets = [0] if total <= limit else [0, max(0, total // 2 - slice_size // 2), max(0, total - slice_size)]
        results: List[Dict[str, Any]] = []
        with self.conn.cursor(self._dict_cursor) as cur:
            for off in offsets:
                cur.execute(f"SELECT * FROM {qt} LIMIT %s OFFSET %s;", (slice_size, off))
                for r in cur.fetchall():
                    results.append({k: _normalize_cell(v) for k, v in r.items()})
        return results[:limit]

    def sample_non_null_column(
        self, table: str, column: str, limit: int = 25
    ) -> List[Any]:
        qt = self.quote_ident(table)
        qc = self.quote_ident(column)
        with self.conn.cursor() as cur:
            cur.execute(
                f"SELECT {qc} FROM {qt} WHERE {qc} IS NOT NULL LIMIT %s;", (limit,)
            )
            return [_normalize_cell(r[0]) for r in cur.fetchall()]

    def execute_select(
        self, sql: str, params: Optional[Sequence[Any]] = None
    ) -> Tuple[List[str], List[Dict[str, Any]]]:
        with self.conn.cursor() as cur:
            cur.execute(sql, tuple(params or ()))
            columns = [desc[0] for desc in (cur.description or [])]
            rows = []
            for raw in cur.fetchall():
                rows.append(
                    {col: _normalize_cell(raw[idx]) for idx, col in enumerate(columns)}
                )
            return columns, rows

    def close(self) -> None:
        self.conn.close()


def create_adapter(target: str, read_only: bool = True) -> DatabaseAdapter:
    """Create the appropriate DatabaseAdapter from a file path or DSN URI."""
    lower = target.lower()
    if lower.startswith(("postgresql://", "postgres://")):
        return PostgresAdapter(target, read_only=read_only)
    if lower.startswith("mysql://"):
        return MySQLAdapter(target, read_only=read_only)
    if lower.startswith("sqlite:///"):
        path = target[len("sqlite:///") :]
        return SQLiteAdapter(path, read_only=read_only)
    return SQLiteAdapter(target, read_only=read_only)


def default_db_target() -> str:
    """Resolve default DB target from SAFFRON_DB_URL env var or local SQLite file."""
    return os.environ.get("SAFFRON_DB_URL", "sql/sqlite/saffron_bank.db")
