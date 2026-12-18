"""Database schema profiler and stratified sample collector."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List

from saffron_masking.engine.adapters import DatabaseAdapter


@dataclass
class ColumnProfile:
    """Metadata and sample statistics for a single database column."""

    table: str
    name: str
    data_type: str
    nullable: bool
    primary_key: bool
    row_count: int
    sample_values: List[Any] = field(default_factory=list)
    non_null_values: List[Any] = field(default_factory=list)
    null_ratio: float = 0.0


@dataclass
class TableProfile:
    """Profiled schema and sample data for a single database table."""

    name: str
    row_count: int
    columns: Dict[str, ColumnProfile] = field(default_factory=dict)


def profile_database(
    adapter: DatabaseAdapter,
    sample_size: int = 120,
    non_null_probe: int = 25,
) -> Dict[str, TableProfile]:
    """Profile every table in the target database using stratified sampling."""
    profiles: Dict[str, TableProfile] = {}

    for table in adapter.list_tables():
        col_defs = adapter.get_table_columns(table)
        row_count = adapter.get_row_count(table)
        sampled_rows = adapter.sample_rows(table, limit=sample_size)

        col_profiles: Dict[str, ColumnProfile] = {}
        for cdef in col_defs:
            cname = cdef["name"]
            raw_samples = [r.get(cname) for r in sampled_rows]
            non_nulls = [v for v in raw_samples if v is not None and str(v) != ""]

            # Ensure mostly-empty columns still get non-null values inspected
            if len(non_nulls) < non_null_probe and row_count > 0:
                extra = adapter.sample_non_null_column(
                    table, cname, limit=non_null_probe
                )
                seen = {repr(v) for v in non_nulls}
                for val in extra:
                    if val is not None and str(val) != "" and repr(val) not in seen:
                        non_nulls.append(val)
                        seen.add(repr(val))

            total_seen = len(raw_samples)
            null_cnt = sum(1 for v in raw_samples if v is None or str(v) == "")
            null_ratio = round(null_cnt / total_seen, 4) if total_seen else 0.0

            col_profiles[cname] = ColumnProfile(
                table=table,
                name=cname,
                data_type=cdef["type"],
                nullable=bool(cdef["nullable"]),
                primary_key=bool(cdef["primary_key"]),
                row_count=row_count,
                sample_values=raw_samples,
                non_null_values=non_nulls,
                null_ratio=null_ratio,
            )

        profiles[table] = TableProfile(
            name=table,
            row_count=row_count,
            columns=col_profiles,
        )

    return profiles
