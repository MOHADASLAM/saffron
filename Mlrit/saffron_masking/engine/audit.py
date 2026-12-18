"""Append-only JSONL audit logger for query executions and security blocks."""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional


class AuditLogger:
    """Thread-safe append-only JSONL audit logger."""

    def __init__(self, log_path: str | Path = "audit_log.jsonl") -> None:
        self.log_path = Path(log_path)
        self._lock = threading.Lock()

    def log_event(
        self,
        *,
        username: str,
        role: str,
        dialect: str,
        raw_sql: str,
        rewritten_sql: Optional[str],
        tables_accessed: List[str],
        masked_columns: List[str],
        row_count: int,
        status: str,
        reason: Optional[str] = None,
        execution_ms: float = 0.0,
    ) -> Dict[str, Any]:
        entry: Dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "username": username,
            "role": role,
            "dialect": dialect,
            "raw_sql": raw_sql,
            "rewritten_sql": rewritten_sql,
            "tables_accessed": tables_accessed,
            "masked_columns": masked_columns,
            "row_count": row_count,
            "status": status,
            "reason": reason,
            "execution_ms": round(execution_ms, 2),
        }
        line = json.dumps(entry, ensure_ascii=False)
        with self._lock:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        return entry

    def read_logs(self, limit: int = 100) -> List[Dict[str, Any]]:
        if not self.log_path.exists():
            return []
        with self._lock:
            lines = self.log_path.read_text(encoding="utf-8").splitlines()
        entries: List[Dict[str, Any]] = []
        for line in reversed(lines[-limit:]):
            line = line.strip()
            if not line:
                continue
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return entries
