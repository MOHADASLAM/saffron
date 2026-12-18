"""AST-based SQL guard using sqlglot: SELECT-only enforcement, SELECT * expansion, and column lineage."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

import sqlglot
from sqlglot import exp

from saffron_masking.config.default_rules import (
    PII_FREE_TEXT,
    ROLE_POLICY_MATRIX,
    ROLES,
    TAG_FREE_TEXT_PII,
    TAG_JSON_PII,
    TAG_PII_HIGH,
    TAG_PII_MEDIUM,
    TAG_FINANCIAL,
    TAG_PUBLIC,
)

# Sensitivity ordering for expression lineage (higher index = stricter)
_TAG_PRIORITY = {
    TAG_PUBLIC: 0,
    TAG_FINANCIAL: 1,
    TAG_PII_MEDIUM: 2,
    TAG_FREE_TEXT_PII: 3,
    TAG_JSON_PII: 3,
    TAG_PII_HIGH: 4,
}

_FORBIDDEN_AST_NODES = (
    exp.Insert,
    exp.Update,
    exp.Delete,
    exp.Drop,
    exp.Alter,
    exp.Create,
    exp.Command,
    exp.Merge,
)
# Optional sqlglot AST classes depending on sqlglot version
for _cls_name in ("Replace", "TruncateTable", "Pragma", "Attach", "Detach", "Set"):
    _cls = getattr(exp, _cls_name, None)
    if _cls is not None:
        _FORBIDDEN_AST_NODES = _FORBIDDEN_AST_NODES + (_cls,)


class SQLGuardError(ValueError):
    """Raised when a SQL query violates read-only or syntax policies."""


@dataclass
class GuardedQuery:
    """Validated and column-resolved SQL query ready for execution and masking."""

    raw_sql: str
    rewritten_sql: str
    dialect: str
    tables_accessed: List[str]
    output_columns: List[str]
    column_policies: Dict[str, Dict[str, Any]] = field(default_factory=dict)


def _dialect_for_sqlglot(dialect: str) -> str:
    d = dialect.lower()
    if d in ("postgresql", "postgres"):
        return "postgres"
    if d == "mysql":
        return "mysql"
    return "sqlite"


def _quote_for_dialect(ident: str, dialect: str) -> str:
    if dialect == "postgres":
        return '"' + ident.replace('"', '""') + '"'
    return "`" + ident.replace("`", "``") + "`"


def _build_schema_index(
    policy: Dict[str, Any]
) -> Tuple[
    Dict[str, str],
    Dict[str, Dict[str, Tuple[str, str, Dict[str, Any]]]],
]:
    """Build case-insensitive table and column lookup maps from policy.json."""
    table_map: Dict[str, str] = {}
    col_map: Dict[str, Dict[str, Tuple[str, str, Dict[str, Any]]]] = {}
    for actual_table, tmeta in policy.get("tables", {}).items():
        t_low = actual_table.lower()
        table_map[t_low] = actual_table
        col_map[t_low] = {}
        for actual_col, cmeta in tmeta.get("columns", {}).items():
            col_map[t_low][actual_col.lower()] = (actual_table, actual_col, cmeta)
    return table_map, col_map


def _is_count_only_expr(node: exp.Expression) -> bool:
    """Return True if expression is purely COUNT(...) / COUNT(*), which yields a scalar count."""
    if isinstance(node, exp.Alias):
        return _is_count_only_expr(node.this)
    return isinstance(node, exp.Count)


def _resolve_column_ref(
    col_node: exp.Column,
    alias_to_table: Dict[str, str],
    cte_columns: Dict[str, Dict[str, Dict[str, Any]]],
    col_map: Dict[str, Dict[str, Tuple[str, str, Dict[str, Any]]]],
) -> Optional[Tuple[Optional[str], str, Dict[str, Any]]]:
    """Resolve an exp.Column to (actual_table_or_none, actual_col, policy_dict)."""
    col_name = col_node.name
    col_low = col_name.lower()
    qualifier = col_node.table.lower() if col_node.table else None

    if qualifier:
        target = alias_to_table.get(qualifier, qualifier)
        if target in cte_columns and col_low in cte_columns[target]:
            return None, col_name, cte_columns[target][col_low]
        if target in col_map and col_low in col_map[target]:
            actual_t, actual_c, meta = col_map[target][col_low]
            return actual_t, actual_c, meta
        return None, col_name, {}

    # Unqualified column: search active aliases in order
    matches: List[Tuple[Optional[str], str, Dict[str, Any]]] = []
    for target in alias_to_table.values():
        if target in cte_columns and col_low in cte_columns[target]:
            matches.append((None, col_name, cte_columns[target][col_low]))
        elif target in col_map and col_low in col_map[target]:
            actual_t, actual_c, meta = col_map[target][col_low]
            matches.append((actual_t, actual_c, meta))
    if len(matches) == 1:
        return matches[0]
    if matches:
        # Pick the highest sensitivity if ambiguous across joined tables
        matches.sort(
            key=lambda m: _TAG_PRIORITY.get(m[2].get("sensitivity_tag", TAG_PUBLIC), 0),
            reverse=True,
        )
        return matches[0]
    return None, col_name, {}


def _merge_policies(policies: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Combine multiple column policies (for expressions referencing >1 column)."""
    sensitive = [p for p in policies if p and p.get("pii_type")]
    if not sensitive:
        return {
            "pii_type": None,
            "sensitivity_tag": TAG_PUBLIC,
            "strategies": {r: "raw" for r in ROLES},
            "embedded_pii_types": [],
        }
    if len(sensitive) == 1:
        return sensitive[0]

    # Multiple sensitive columns combined into a derived expression -> scrub as free text
    embedded = sorted(
        {
            p["pii_type"]
            for p in sensitive
            if p.get("pii_type")
        }
    )
    return {
        "pii_type": PII_FREE_TEXT,
        "sensitivity_tag": TAG_FREE_TEXT_PII,
        "strategies": {
            role: ROLE_POLICY_MATRIX.get(role, {}).get(PII_FREE_TEXT, "raw")
            for role in ROLES
        },
        "embedded_pii_types": embedded,
    }


def _analyze_select(
    select_ast: exp.Select,
    dialect: str,
    table_map: Dict[str, str],
    col_map: Dict[str, Dict[str, Tuple[str, str, Dict[str, Any]]]],
    cte_columns: Dict[str, Dict[str, Dict[str, Any]]],
) -> Tuple[List[str], Dict[str, Dict[str, Any]], List[str]]:
    """Expand SELECT * and resolve every projected column's policy for a Select node."""
    alias_to_table: Dict[str, str] = {}
    ordered_sources: List[Tuple[str, Optional[str]]] = []
    tables_accessed: List[str] = []

    # Collect FROM and JOIN sources in this SELECT scope (excluding sub-selects)
    from_clause = select_ast.args.get("from") or select_ast.args.get("from_")
    source_nodes: List[exp.Expression] = []
    if from_clause is not None and from_clause.this is not None:
        source_nodes.append(from_clause.this)
    for join_node in select_ast.args.get("joins") or []:
        if join_node.this is not None:
            source_nodes.append(join_node.this)

    for src in source_nodes:
        if isinstance(src, exp.Table):
            t_low = src.name.lower()
            alias_low = (src.alias or src.name).lower()
            alias_to_table[alias_low] = t_low
            ordered_sources.append((t_low, src.alias or None))
            if t_low in table_map and table_map[t_low] not in tables_accessed:
                tables_accessed.append(table_map[t_low])
        elif isinstance(src, exp.Subquery):
            sub_alias = (src.alias or "_sub").lower()
            sub_sel = src.this
            if isinstance(sub_sel, exp.Select):
                _, sub_pols, sub_tables = _analyze_select(
                    sub_sel, dialect, table_map, col_map, cte_columns
                )
                cte_columns[sub_alias] = {k.lower(): v for k, v in sub_pols.items()}
                alias_to_table[sub_alias] = sub_alias
                ordered_sources.append((sub_alias, src.alias or None))
                for t in sub_tables:
                    if t not in tables_accessed:
                        tables_accessed.append(t)

    # Expand * / alias.* projections and normalize exact column casing
    new_expressions: List[exp.Expression] = []
    output_columns: List[str] = []
    out_policies: Dict[str, Dict[str, Any]] = {}

    for expr in select_ast.expressions:
        # Case 1: bare SELECT *
        if isinstance(expr, exp.Star):
            expanded_any = False
            for t_low, alias_str in ordered_sources:
                qual = alias_str or table_map.get(t_low, t_low)
                if t_low in cte_columns:
                    for c_low, c_meta in cte_columns[t_low].items():
                        col_id = exp.Column(
                            this=exp.to_identifier(c_low, quoted=True),
                            table=exp.to_identifier(qual, quoted=True),
                        )
                        new_expressions.append(col_id)
                        output_columns.append(c_low)
                        out_policies[c_low] = c_meta
                        expanded_any = True
                elif t_low in col_map:
                    for _, (_, actual_col, c_meta) in col_map[t_low].items():
                        col_id = exp.Column(
                            this=exp.to_identifier(actual_col, quoted=True),
                            table=exp.to_identifier(qual, quoted=True),
                        )
                        new_expressions.append(col_id)
                        output_columns.append(actual_col)
                        out_policies[actual_col] = c_meta
                        expanded_any = True
            if not expanded_any:
                new_expressions.append(expr)
            continue

        # Case 2: table.* or alias.*
        if isinstance(expr, exp.Column) and isinstance(expr.this, exp.Star):
            qual = expr.table
            t_low = alias_to_table.get(qual.lower(), qual.lower())
            expanded_any = False
            if t_low in cte_columns:
                for c_low, c_meta in cte_columns[t_low].items():
                    new_expressions.append(
                        exp.Column(
                            this=exp.to_identifier(c_low, quoted=True),
                            table=exp.to_identifier(qual, quoted=True),
                        )
                    )
                    output_columns.append(c_low)
                    out_policies[c_low] = c_meta
                    expanded_any = True
            elif t_low in col_map:
                for _, (_, actual_col, c_meta) in col_map[t_low].items():
                    new_expressions.append(
                        exp.Column(
                            this=exp.to_identifier(actual_col, quoted=True),
                            table=exp.to_identifier(qual, quoted=True),
                        )
                    )
                    output_columns.append(actual_col)
                    out_policies[actual_col] = c_meta
                    expanded_any = True
            if not expanded_any:
                new_expressions.append(expr)
            continue

        # Case 3: explicit column or expression (with optional AS alias)
        new_expressions.append(expr)
        if _is_count_only_expr(expr):
            out_name = expr.alias_or_name or "count"
            output_columns.append(out_name)
            out_policies[out_name] = {
                "pii_type": None,
                "sensitivity_tag": TAG_PUBLIC,
                "strategies": {r: "raw" for r in ROLES},
                "embedded_pii_types": [],
            }
            continue

        # Resolve direct column or composite expression
        inner = expr.this if isinstance(expr, exp.Alias) else expr
        if isinstance(inner, exp.Column):
            _, actual_col, c_meta = _resolve_column_ref(
                inner, alias_to_table, cte_columns, col_map
            )
            # Normalize column identifier casing in AST so Postgres handles CARD_NO cleanly
            inner.set("this", exp.to_identifier(actual_col, quoted=True))
            out_name = expr.alias if isinstance(expr, exp.Alias) and expr.alias else actual_col
            output_columns.append(out_name)
            out_policies[out_name] = c_meta or {
                "pii_type": None,
                "sensitivity_tag": TAG_PUBLIC,
                "strategies": {r: "raw" for r in ROLES},
                "embedded_pii_types": [],
            }
        else:
            ref_policies: List[Dict[str, Any]] = []
            for ref_col in inner.find_all(exp.Column):
                _, actual_col, c_meta = _resolve_column_ref(
                    ref_col, alias_to_table, cte_columns, col_map
                )
                ref_col.set("this", exp.to_identifier(actual_col, quoted=True))
                if c_meta:
                    ref_policies.append(c_meta)
            out_name = expr.alias_or_name or inner.sql(dialect=dialect)
            output_columns.append(out_name)
            out_policies[out_name] = _merge_policies(ref_policies)

    # Also quote any columns in WHERE, ON, ORDER BY, GROUP BY for Postgres uppercase safety
    for clause_key in ("where", "group", "having", "order"):
        clause = select_ast.args.get(clause_key)
        if clause is not None:
            for ref_col in clause.find_all(exp.Column):
                if not isinstance(ref_col.this, exp.Star):
                    _, actual_col, _ = _resolve_column_ref(
                        ref_col, alias_to_table, cte_columns, col_map
                    )
                    ref_col.set("this", exp.to_identifier(actual_col, quoted=True))
    for join_node in select_ast.args.get("joins") or []:
        on_clause = join_node.args.get("on")
        if on_clause is not None:
            for ref_col in on_clause.find_all(exp.Column):
                if not isinstance(ref_col.this, exp.Star):
                    _, actual_col, _ = _resolve_column_ref(
                        ref_col, alias_to_table, cte_columns, col_map
                    )
                    ref_col.set("this", exp.to_identifier(actual_col, quoted=True))

    select_ast.set("expressions", new_expressions)
    return output_columns, out_policies, tables_accessed


def validate_and_rewrite_sql(
    sql: str,
    policy: Dict[str, Any],
    dialect: str = "sqlite",
) -> GuardedQuery:
    """Parse SQL with sqlglot, block non-SELECT queries, expand *, and resolve column policies."""
    if not sql or not sql.strip():
        raise SQLGuardError("Query cannot be empty.")

    sg_dialect = _dialect_for_sqlglot(dialect)
    try:
        statements = sqlglot.parse(sql, read=sg_dialect)
    except Exception as exc:
        raise SQLGuardError(f"SQL syntax error: {exc}") from exc

    statements = [s for s in statements if s is not None]
    if len(statements) != 1:
        raise SQLGuardError(
            "Only a single SELECT statement is allowed (multi-statement queries are blocked)."
        )

    ast = statements[0]

    # Reject any DML/DDL/Admin command anywhere in the AST
    for forbidden in ast.find_all(*_FORBIDDEN_AST_NODES):
        raise SQLGuardError(
            f"Blocked non-SELECT operation ({type(forbidden).__name__}). Only read-only SELECT queries are permitted."
        )

    if not isinstance(ast, (exp.Select, exp.Union)):
        raise SQLGuardError(
            f"Only SELECT queries are allowed; received {type(ast).__name__}."
        )

    table_map, col_map = _build_schema_index(policy)
    cte_columns: Dict[str, Dict[str, Dict[str, Any]]] = {}

    # Process CTEs if present on root AST
    with_clause = ast.args.get("with") or ast.args.get("with_")
    tables_accessed: List[str] = []
    if with_clause is not None:
        for cte in with_clause.expressions:
            if isinstance(cte, exp.CTE) and isinstance(cte.this, exp.Select):
                _, cte_pols, cte_tbls = _analyze_select(
                    cte.this, sg_dialect, table_map, col_map, cte_columns
                )
                cte_columns[cte.alias_or_name.lower()] = {
                    k.lower(): v for k, v in cte_pols.items()
                }
                for t in cte_tbls:
                    if t not in tables_accessed:
                        tables_accessed.append(t)

    if isinstance(ast, exp.Select):
        output_cols, col_policies, main_tables = _analyze_select(
            ast, sg_dialect, table_map, col_map, cte_columns
        )
        for t in main_tables:
            if t not in tables_accessed:
                tables_accessed.append(t)
    else:
        # Union: analyze left and right branches; merge policies by column position/name
        output_cols = []
        col_policies = {}
        for branch in ast.flatten():
            if isinstance(branch, exp.Select):
                b_cols, b_pols, b_tables = _analyze_select(
                    branch, sg_dialect, table_map, col_map, cte_columns
                )
                if not output_cols:
                    output_cols = b_cols
                for idx, col_name in enumerate(b_cols):
                    target_name = output_cols[idx] if idx < len(output_cols) else col_name
                    existing = col_policies.get(target_name)
                    candidate = b_pols.get(col_name, {})
                    col_policies[target_name] = (
                        _merge_policies([existing, candidate]) if existing else candidate
                    )
                for t in b_tables:
                    if t not in tables_accessed:
                        tables_accessed.append(t)

    rewritten_sql = ast.sql(dialect=sg_dialect)
    return GuardedQuery(
        raw_sql=sql,
        rewritten_sql=rewritten_sql,
        dialect=dialect,
        tables_accessed=tables_accessed,
        output_columns=output_cols,
        column_policies=col_policies,
    )
