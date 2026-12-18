"""Role-based dynamic masking transforms and free-text/JSON PII scrubber."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Dict, List, Optional

from saffron_masking.config.default_rules import (
    COLUMN_ALIASES,
    DEFAULT_HASH_SALT,
    PII_AADHAAR,
    PII_ACCOUNT,
    PII_ADDRESS,
    PII_BALANCE,
    PII_CARD,
    PII_CREDIT_SCORE,
    PII_DOB,
    PII_EMAIL,
    PII_EMPLOYER,
    PII_FREE_TEXT,
    PII_IFSC,
    PII_JSON,
    PII_NAME,
    PII_PAN,
    PII_PHONE,
    PII_PHONE_IN,
    PII_PHONE_US,
    PII_REFERENCE,
    PII_SSN,
    PII_UPI,
    REGEX_PATTERNS,
    ROLES,
)
from saffron_masking.scanner.detector import is_luhn_valid


def normalize_role(role: str) -> str:
    """Validate and normalize role name (Admin, Support, Analyst)."""
    for r in ROLES:
        if r.lower() == (role or "").strip().lower():
            return r
    raise ValueError(f"Unsupported role '{role}'. Must be one of: {', '.join(ROLES)}")


def hash_value(value: Any, salt: str = DEFAULT_HASH_SALT) -> Optional[str]:
    """Deterministic salted SHA-256 token preserving NULL and joinability."""
    if value is None:
        return None
    digest = hashlib.sha256(f"{salt}:{value}".encode("utf-8")).hexdigest()[:12]
    return f"HASH_{digest}"


def _partial_card(val: str) -> str:
    digits = re.sub(r"[\s-]", "", val)
    if len(digits) < 8:
        return "XXXX-XXXX"
    first4 = digits[:4]
    last4 = digits[-4:]
    return f"{first4}-XXXX-XXXX-{last4}"


def _partial_aadhaar(val: str) -> str:
    digits = re.sub(r"[\s-]", "", val)
    if len(digits) < 4:
        return "XXXX-XXXX-XXXX"
    return f"XXXX-XXXX-{digits[-4:]}"


def _partial_pan(val: str) -> str:
    s = val.strip()
    if len(s) < 4:
        return "XXXXXXXXXX"
    return f"{s[:2]}{'*' * max(1, len(s) - 3)}{s[-1]}"


def _partial_ssn(val: str) -> str:
    digits = re.sub(r"\D", "", val)
    if len(digits) < 4:
        return "XXX-XX-XXXX"
    return f"XXX-XX-{digits[-4:]}"


def _partial_digits_tail(val: str, keep_tail: int = 4) -> str:
    s = str(val)
    if len(s) <= keep_tail:
        return "X" * len(s)
    return ("X" * (len(s) - keep_tail)) + s[-keep_tail:]


def _partial_phone(val: str) -> str:
    s = val.strip()
    digits = re.sub(r"\D", "", s)
    if len(digits) <= 4:
        return "X" * len(digits)
    tail = digits[-4:]
    if s.startswith("+91"):
        return f"+91-XXXXXX{tail}"
    if s.startswith("+1"):
        return f"+1-XXX-XXX-{tail}"
    if "-" in s and len(digits) == 7:
        return f"XXX-{tail}"
    if "-" in s and len(digits) == 10 and s.startswith(("555", "1-555")):
        return f"XXX-XXX-{tail}"
    return f"{'X' * (len(digits) - 4)}{tail}"


def _partial_email(val: str) -> str:
    s = val.strip()
    if "@" not in s:
        return "***"
    local, domain = s.split("@", 1)
    head = local[0] if local else "*"
    return f"{head}***@{domain}"


def _partial_name(val: str) -> str:
    words = val.strip().split()
    if not words:
        return ""
    return " ".join(f"{w[0]}***" if len(w) > 1 else "*" for w in words)


def _partial_dob(val: str) -> str:
    s = val.strip()
    m = re.match(r"^(\d{4})[-/]\d{1,2}[-/]\d{1,2}", s)
    if m:
        return f"{m.group(1)}-XX-XX"
    return "XXXX-XX-XX"


def _partial_address(val: str) -> str:
    s = val.strip()
    if s.isdigit() and len(s) in (5, 6):
        return ("X" * (len(s) - 3)) + s[-3:]
    if "," in s:
        tail = s.split(",")[-1].strip()
        return f"***, {tail}"
    words = s.split()
    if len(words) > 1:
        return f"*** {words[-1]}"
    return "****"


def _range_band(value: Any, pii_type: Optional[str]) -> str:
    try:
        num = float(value)
    except (TypeError, ValueError):
        return "[REDACTED]"

    if pii_type == PII_CREDIT_SCORE:
        low = int(num // 50) * 50
        return f"{low}-{low + 49}"

    if num < 0:
        return "< 0"
    if num < 10_000:
        return "< 10K"
    if num < 50_000:
        return "10K - 50K"
    if num < 100_000:
        return "50K - 1L"
    if num < 500_000:
        return "1L - 5L"
    if num < 2_500_000:
        return "5L - 25L"
    return "> 25L"


def partial_mask_value(value: Any, pii_type: Optional[str]) -> Any:
    """Apply role=Support partial masking while preserving NULL."""
    if value is None:
        return None
    s = str(value)
    if pii_type == PII_CARD:
        return _partial_card(s)
    if pii_type == PII_AADHAAR:
        return _partial_aadhaar(s)
    if pii_type == PII_PAN:
        return _partial_pan(s)
    if pii_type == PII_SSN:
        return _partial_ssn(s)
    if pii_type in (PII_ACCOUNT, PII_REFERENCE):
        return _partial_digits_tail(s, 4)
    if pii_type == PII_PHONE:
        return _partial_phone(s)
    if pii_type in (PII_EMAIL, PII_UPI):
        return _partial_email(s)
    if pii_type in (PII_NAME, PII_EMPLOYER):
        return _partial_name(s)
    if pii_type == PII_DOB:
        return _partial_dob(s)
    if pii_type == PII_ADDRESS:
        return _partial_address(s)
    if pii_type in (PII_BALANCE, PII_CREDIT_SCORE):
        return _range_band(value, pii_type)
    return value


def scrub_free_text(text: str, mode: str = "redact") -> str:
    """Scrub embedded PII inside unstructured prose (Hinglish, emoji, SMS notes)."""
    if not text:
        return text

    out = text

    # 1. Card numbers (Luhn-verified so random long numbers aren't falsely flagged)
    def _repl_card(m: re.Match[str]) -> str:
        raw = m.group(0)
        if not is_luhn_valid(raw):
            return raw
        return _partial_card(raw) if mode == "partial" else "[REDACTED_CARD]"

    out = REGEX_PATTERNS[PII_CARD].sub(_repl_card, out)

    # 2. SSN
    out = REGEX_PATTERNS[PII_SSN].sub(
        lambda m: _partial_ssn(m.group(0)) if mode == "partial" else "[REDACTED_SSN]",
        out,
    )

    # 3. PAN
    out = REGEX_PATTERNS[PII_PAN].sub(
        lambda m: _partial_pan(m.group(0)) if mode == "partial" else "[REDACTED_PAN]",
        out,
    )

    # 4. Email
    out = REGEX_PATTERNS[PII_EMAIL].sub(
        lambda m: _partial_email(m.group(0)) if mode == "partial" else "[REDACTED_EMAIL]",
        out,
    )

    # 5. UPI handles (@saffronupi, etc.)
    out = REGEX_PATTERNS[PII_UPI].sub(
        lambda m: _partial_email(m.group(0)) if mode == "partial" else "[REDACTED_UPI]",
        out,
    )

    # 6. Contextual account numbers in free text (e.g., "Account 16139099060456", "A/C NO: 54711815567381")
    acct_ctx = re.compile(r"(?i)\b(account|acct|a/c(?:\s*no\.?)?)(\s*[:#-]?\s*)(\d{10,18})\b")
    out = acct_ctx.sub(
        lambda m: (
            f"{m.group(1)}{m.group(2)}{_partial_digits_tail(m.group(3), 4)}"
            if mode == "partial"
            else f"{m.group(1)}{m.group(2)}[REDACTED_ACCOUNT]"
        ),
        out,
    )

    # 7. Aadhaar (12-digit blocks; skip if already masked like XXXX-XXXX-1234)
    def _repl_aadhaar(m: re.Match[str]) -> str:
        raw = m.group(0)
        return _partial_aadhaar(raw) if mode == "partial" else "[REDACTED_AADHAAR]"

    out = REGEX_PATTERNS[PII_AADHAAR].sub(_repl_aadhaar, out)

    # 8. Indian & US phones
    out = REGEX_PATTERNS[PII_PHONE_IN].sub(
        lambda m: _partial_phone(m.group(0)) if mode == "partial" else "[REDACTED_PHONE]",
        out,
    )
    out = REGEX_PATTERNS[PII_PHONE_US].sub(
        lambda m: _partial_phone(m.group(0)) if mode == "partial" else "[REDACTED_PHONE]",
        out,
    )

    return out


def _scrub_json_node(node: Any, mode: str, key_hint: Optional[str] = None) -> Any:
    if node is None:
        return None
    if isinstance(node, dict):
        return {k: _scrub_json_node(v, mode, key_hint=str(k)) for k, v in node.items()}
    if isinstance(node, list):
        return [_scrub_json_node(item, mode, key_hint=key_hint) for item in node]
    if isinstance(node, str):
        if key_hint:
            k_low = key_hint.lower()
            if k_low in COLUMN_ALIASES:
                k_pii, _ = COLUMN_ALIASES[k_low]
                if k_pii not in (PII_FREE_TEXT, PII_JSON):
                    if mode == "partial":
                        return partial_mask_value(node, k_pii)
                    return f"[REDACTED_{k_pii}]"
            if any(tok in k_low for tok in ("card", "pan", "aadhaar", "ssn", "mob", "phone", "email")):
                # Check embedded tokens first, otherwise redact/partial by key hint
                scrubbed = scrub_free_text(node, mode=mode)
                if scrubbed != node:
                    return scrubbed
                if "card" in k_low:
                    return _partial_card(node) if mode == "partial" else "[REDACTED_CARD]"
                if "pan" in k_low:
                    return _partial_pan(node) if mode == "partial" else "[REDACTED_PAN]"
                if "aadhaar" in k_low:
                    return _partial_aadhaar(node) if mode == "partial" else "[REDACTED_AADHAAR]"
                if "ssn" in k_low:
                    return _partial_ssn(node) if mode == "partial" else "[REDACTED_SSN]"
                if "mob" in k_low or "phone" in k_low:
                    return _partial_phone(node) if mode == "partial" else "[REDACTED_PHONE]"
                if "email" in k_low:
                    return _partial_email(node) if mode == "partial" else "[REDACTED_EMAIL]"
        return scrub_free_text(node, mode=mode)
    return node


def scrub_json_or_text(value: Any, mode: str = "redact") -> Any:
    """Scrub JSON documents recursively if valid JSON, otherwise scrub as free text."""
    if value is None:
        return None
    s = str(value)
    stripped = s.strip()
    if (stripped.startswith("{") and stripped.endswith("}")) or (
        stripped.startswith("[") and stripped.endswith("]")
    ):
        try:
            parsed = json.loads(stripped)
            cleaned = _scrub_json_node(parsed, mode=mode)
            return json.dumps(cleaned, ensure_ascii=False)
        except json.JSONDecodeError:
            pass
    return scrub_free_text(s, mode=mode)


def mask_cell(
    value: Any,
    col_policy: Dict[str, Any],
    role: str,
    salt: str = DEFAULT_HASH_SALT,
) -> Any:
    """Apply the configured masking strategy to a single cell, preserving NULLs."""
    if value is None:
        return None

    norm_role = normalize_role(role)
    if norm_role == "Admin":
        return value

    strategy = col_policy.get("strategies", {}).get(norm_role, "raw")
    pii_type = col_policy.get("pii_type")

    if strategy == "raw" or pii_type is None:
        return value
    if strategy == "partial":
        return partial_mask_value(value, pii_type)
    if strategy == "range_band":
        return _range_band(value, pii_type)
    if strategy == "hash":
        return hash_value(value, salt=salt)
    if strategy == "redact":
        return "[REDACTED]"
    if strategy == "scrub_partial":
        return scrub_json_or_text(value, mode="partial")
    if strategy == "scrub_redact":
        return scrub_json_or_text(value, mode="redact")
    return value


def mask_rows(
    rows: List[Dict[str, Any]],
    column_policies: Dict[str, Dict[str, Any]],
    role: str,
    salt: str = DEFAULT_HASH_SALT,
) -> List[Dict[str, Any]]:
    """Dynamically mask all rows in a query result set for the given role."""
    norm_role = normalize_role(role)
    if norm_role == "Admin":
        return rows

    masked_rows: List[Dict[str, Any]] = []
    for row in rows:
        new_row: Dict[str, Any] = {}
        for col_name, val in row.items():
            cpol = column_policies.get(col_name, {})
            new_row[col_name] = mask_cell(val, cpol, norm_role, salt=salt)
        masked_rows.append(new_row)
    return masked_rows
