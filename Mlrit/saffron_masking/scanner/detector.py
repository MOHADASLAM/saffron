"""Rule, Regex, Luhn, JSON, and Free-Text PII detector producing policy.json."""

from __future__ import annotations

import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from saffron_masking.config.default_rules import (
    COLUMN_ALIASES,
    EXACT_VALUE_PATTERNS,
    PII_AADHAAR,
    PII_CARD,
    PII_EMAIL,
    PII_FREE_TEXT,
    PII_IFSC,
    PII_JSON,
    PII_PAN,
    PII_PHONE,
    PII_PHONE_IN,
    PII_PHONE_US,
    PII_SSN,
    PII_UPI,
    REGEX_PATTERNS,
    ROLE_POLICY_MATRIX,
    ROLES,
    STRUCTURAL_KEY_COLUMNS,
    TAG_FREE_TEXT_PII,
    TAG_JSON_PII,
    TAG_PII_HIGH,
    TAG_PII_MEDIUM,
    TAG_PUBLIC,
)
from saffron_masking.engine.adapters import DatabaseAdapter
from saffron_masking.scanner.profiler import ColumnProfile, TableProfile, profile_database


def is_luhn_valid(candidate: str) -> bool:
    """Return True if digit sequence (13..19 digits) satisfies the Luhn check."""
    digits_only = re.sub(r"[\s-]", "", candidate)
    if not digits_only.isdigit() or not (13 <= len(digits_only) <= 19):
        return False
    if len(set(digits_only)) == 1:
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits_only)):
        d = int(ch)
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _flatten_json_values(obj: Any) -> Iterable[Tuple[Optional[str], str]]:
    """Yield (key, string_value) pairs from nested JSON objects/arrays."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, (dict, list)):
                yield from _flatten_json_values(v)
            elif v is not None:
                yield str(k), str(v)
    elif isinstance(obj, list):
        for item in obj:
            yield from _flatten_json_values(item)
    elif obj is not None:
        yield None, str(obj)


def scan_text_for_pii(text: str) -> Set[str]:
    """Detect embedded PII token types inside a free-text or JSON string."""
    found: Set[str] = set()
    if not text:
        return found

    for match in REGEX_PATTERNS[PII_CARD].finditer(text):
        if is_luhn_valid(match.group(0)):
            found.add(PII_CARD)
            break

    if REGEX_PATTERNS[PII_SSN].search(text):
        found.add(PII_SSN)
    if REGEX_PATTERNS[PII_PAN].search(text):
        found.add(PII_PAN)
    if REGEX_PATTERNS[PII_EMAIL].search(text):
        found.add(PII_EMAIL)
    if REGEX_PATTERNS[PII_UPI].search(text):
        found.add(PII_UPI)
    if REGEX_PATTERNS[PII_PHONE_IN].search(text) or REGEX_PATTERNS[PII_PHONE_US].search(text):
        found.add(PII_PHONE)
    if REGEX_PATTERNS[PII_IFSC].search(text):
        found.add(PII_IFSC)

    # Check 12-digit Aadhaar spans that are not part of a longer card number
    for match in REGEX_PATTERNS[PII_AADHAAR].finditer(text):
        span_digits = re.sub(r"[\s-]", "", match.group(0))
        if len(span_digits) == 12:
            found.add(PII_AADHAAR)
            break

    return found


def _detect_from_values(values: List[Any]) -> Tuple[Optional[str], Optional[str], float, List[str]]:
    """Infer PII type from sampled non-null scalar values using Luhn and regexes."""
    str_vals = [str(v).strip() for v in values if v is not None and str(v).strip() != ""]
    if not str_vals:
        return None, None, 0.0, []

    total = len(str_vals)
    luhn_hits = sum(1 for v in str_vals if is_luhn_valid(v))
    if luhn_hits / total >= 0.5:
        return PII_CARD, TAG_PII_HIGH, round(luhn_hits / total, 2), ["luhn_check"]

    best: Tuple[Optional[str], Optional[str], float, List[str]] = (None, None, 0.0, [])
    for pii_type, tag, pattern in EXACT_VALUE_PATTERNS:
        hits = sum(1 for v in str_vals if pattern.match(v))
        ratio = hits / total
        if hits > 0 and ratio >= 0.5 and ratio > best[2]:
            best = (pii_type, tag, round(ratio, 2), [f"regex:{pii_type}"])
    return best


def _scan_unstructured_samples(values: List[Any]) -> Tuple[bool, Set[str]]:
    """Detect whether samples contain JSON and/or embedded PII tokens."""
    is_json = False
    embedded: Set[str] = set()
    for val in values:
        if val is None:
            continue
        s = str(val).strip()
        if not s:
            continue
        if (s.startswith("{") and s.endswith("}")) or (s.startswith("[") and s.endswith("]")):
            try:
                parsed = json.loads(s)
                is_json = True
                for k, v in _flatten_json_values(parsed):
                    if k:
                        k_norm = k.lower()
                        if k_norm in COLUMN_ALIASES:
                            embedded.add(COLUMN_ALIASES[k_norm][0])
                    embedded.update(scan_text_for_pii(v))
                continue
            except json.JSONDecodeError:
                pass
        embedded.update(scan_text_for_pii(s))
    return is_json, embedded


def classify_column(col: ColumnProfile) -> Dict[str, Any]:
    """Classify a profiled column into PII metadata and per-role masking strategies."""
    col_lower = col.name.lower()
    sources: List[str] = []
    embedded_types: Set[str] = set()
    pii_type: Optional[str] = None
    sensitivity_tag: str = TAG_PUBLIC
    confidence: float = 0.0
    note: Optional[str] = None

    # 1. Surrogate structural keys remain joinable & unmasked unless overridden
    if col_lower in STRUCTURAL_KEY_COLUMNS:
        return {
            "table": col.table,
            "column": col.name,
            "data_type": col.data_type,
            "nullable": col.nullable,
            "primary_key": col.primary_key,
            "pii_type": None,
            "sensitivity_tag": TAG_PUBLIC,
            "confidence": 1.0,
            "detection_sources": ["structural_key"],
            "embedded_pii_types": [],
            "strategies": {role: "raw" for role in ROLES},
            "sample_count": len(col.non_null_values),
            "null_ratio": col.null_ratio,
            "inspection_note": "Structural join/primary identifier",
        }

    # 2. Check alias dictionary
    if col_lower in COLUMN_ALIASES:
        pii_type, sensitivity_tag = COLUMN_ALIASES[col_lower]
        confidence = 0.92
        sources.append("column_alias")

    # 3. Inspect sample values (exact patterns + Luhn)
    val_pii, val_tag, val_conf, val_sources = _detect_from_values(col.non_null_values)
    if val_pii:
        if pii_type is None:
            pii_type = val_pii
            sensitivity_tag = val_tag or TAG_PII_MEDIUM
            confidence = val_conf
        elif val_pii == pii_type:
            confidence = max(confidence, 0.98)
        sources.extend(val_sources)

    # 4. Inspect unstructured / JSON / free-text columns for embedded PII
    is_json, embedded_types = _scan_unstructured_samples(col.non_null_values)
    if pii_type in (PII_FREE_TEXT, PII_JSON) or embedded_types:
        if is_json:
            pii_type = PII_JSON
            sensitivity_tag = TAG_JSON_PII
            sources.append("json_scan")
            confidence = max(confidence, 0.95 if embedded_types else 0.75)
        elif pii_type == PII_FREE_TEXT or (pii_type is None and embedded_types):
            pii_type = PII_FREE_TEXT
            sensitivity_tag = TAG_FREE_TEXT_PII
            sources.append("free_text_scan")
            confidence = max(confidence, 0.93 if embedded_types else 0.75)

    # 5. Unknown / generic column inspection note (e.g., loan_applications.col_7)
    if pii_type is None:
        sample_preview = [str(v) for v in col.non_null_values[:3]]
        sources.append("sample_inspection")
        confidence = 0.9 if col.non_null_values else 0.5
        if col.non_null_values:
            distinct_vals = Counter(str(v) for v in col.non_null_values)
            note = (
                f"Inspected {len(col.non_null_values)} non-null samples "
                f"(top values: {', '.join(k for k, _ in distinct_vals.most_common(3))}); "
                "no PII patterns matched."
            )
        else:
            note = "Column contains only NULL/empty values in inspected rows; no PII detected."
        if sample_preview and not note:
            note = "No PII detected."

    # 6. Resolve role strategies
    if pii_type is None:
        strategies = {role: "raw" for role in ROLES}
    else:
        strategies = {
            role: ROLE_POLICY_MATRIX.get(role, {}).get(pii_type, "raw")
            for role in ROLES
        }

    return {
        "table": col.table,
        "column": col.name,
        "data_type": col.data_type,
        "nullable": col.nullable,
        "primary_key": col.primary_key,
        "pii_type": pii_type,
        "sensitivity_tag": sensitivity_tag,
        "confidence": round(confidence, 2),
        "detection_sources": sorted(set(sources)),
        "embedded_pii_types": sorted(embedded_types),
        "strategies": strategies,
        "sample_count": len(col.non_null_values),
        "null_ratio": col.null_ratio,
        "inspection_note": note,
    }


def build_policy(
    profiles: Dict[str, TableProfile],
    dialect: str,
) -> Dict[str, Any]:
    """Build a complete policy dictionary from profiled database tables."""
    tables_out: Dict[str, Any] = {}
    tag_counts: Counter[str] = Counter()
    pii_columns_total = 0

    for table_name, tprof in profiles.items():
        cols_out: Dict[str, Any] = {}
        for col_name, cprof in tprof.columns.items():
            entry = classify_column(cprof)
            cols_out[col_name] = entry
            tag_counts[entry["sensitivity_tag"]] += 1
            if entry["pii_type"] is not None:
                pii_columns_total += 1

        tables_out[table_name] = {
            "row_count": tprof.row_count,
            "columns": cols_out,
        }

    return {
        "version": "1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "dialect": dialect,
        "summary": {
            "table_count": len(tables_out),
            "pii_columns_detected": pii_columns_total,
            "tag_distribution": dict(tag_counts),
        },
        "roles": ROLE_POLICY_MATRIX,
        "tables": tables_out,
    }


def scan_and_build_policy(
    adapter: DatabaseAdapter,
    output_path: Optional[str | Path] = "policy.json",
    sample_size: int = 120,
) -> Dict[str, Any]:
    """Scan a database via `adapter`, classify columns, and optionally save policy.json."""
    profiles = profile_database(adapter, sample_size=sample_size)
    policy = build_policy(profiles, dialect=adapter.dialect)
    if output_path is not None:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(policy, indent=2, ensure_ascii=False), encoding="utf-8")
    return policy


def load_policy(path: str | Path = "policy.json") -> Dict[str, Any]:
    """Load an existing policy.json file."""
    return json.loads(Path(path).read_text(encoding="utf-8"))
