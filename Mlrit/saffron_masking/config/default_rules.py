"""Default PII classification rules, regex patterns, aliases, and role policies."""

from __future__ import annotations

import re
from typing import Dict, List, Tuple

ROLES = ("Admin", "Support", "Analyst")

# Sensitivity tags aligned with compliance requirements
TAG_PII_HIGH = "PII_HIGH"
TAG_PII_MEDIUM = "PII_MEDIUM"
TAG_FINANCIAL = "FINANCIAL_CONFIDENTIAL"
TAG_FREE_TEXT_PII = "FREE_TEXT_PII"
TAG_JSON_PII = "JSON_PII"
TAG_PUBLIC = "NON_SENSITIVE"

# Canonical PII types
PII_CARD = "CARD_NUMBER"
PII_SSN = "SSN"
PII_AADHAAR = "AADHAAR"
PII_PAN = "PAN"
PII_ACCOUNT = "ACCOUNT_NUMBER"
PII_NAME = "FULL_NAME"
PII_PHONE = "PHONE"
PII_EMAIL = "EMAIL"
PII_DOB = "DOB"
PII_ADDRESS = "ADDRESS"
PII_BALANCE = "BALANCE"
PII_CREDIT_SCORE = "CREDIT_SCORE"
PII_IFSC = "IFSC"
PII_REFERENCE = "REFERENCE_ID"
PII_EMPLOYER = "EMPLOYER"
PII_UPI = "UPI_ID"
PII_PHONE_IN = "PHONE_IN"
PII_PHONE_US = "PHONE_US"
PII_FREE_TEXT = "FREE_TEXT"
PII_JSON = "JSON_DOCUMENT"

# Column alias dictionary: normalized lowercase column name -> (pii_type, sensitivity_tag)
COLUMN_ALIASES: Dict[str, Tuple[str, str]] = {
    # Cards (handles uppercase CARD_NO, LINKED_ACCT, NAME_ON_CARD, CREDIT_LIMIT, OUTSTANDING_AMT)
    "card_no": (PII_CARD, TAG_PII_HIGH),
    "card_number": (PII_CARD, TAG_PII_HIGH),
    "linked_acct": (PII_ACCOUNT, TAG_PII_HIGH),
    "name_on_card": (PII_NAME, TAG_PII_MEDIUM),
    "credit_limit": (PII_BALANCE, TAG_FINANCIAL),
    "outstanding_amt": (PII_BALANCE, TAG_FINANCIAL),
    # KYC & Government IDs
    "pan_no": (PII_PAN, TAG_PII_HIGH),
    "pan": (PII_PAN, TAG_PII_HIGH),
    "aadhaar_no": (PII_AADHAAR, TAG_PII_HIGH),
    "aadhaar": (PII_AADHAAR, TAG_PII_HIGH),
    "aadhar_no": (PII_AADHAAR, TAG_PII_HIGH),
    "ssn": (PII_SSN, TAG_PII_HIGH),
    # Accounts & References
    "account_no": (PII_ACCOUNT, TAG_PII_HIGH),
    "acct_no": (PII_ACCOUNT, TAG_PII_HIGH),
    "ifsc": (PII_IFSC, TAG_FINANCIAL),
    "ref_no": (PII_REFERENCE, TAG_FINANCIAL),
    "rrn": (PII_REFERENCE, TAG_FINANCIAL),
    # Names & Relationships (including Hindi/abbreviated names)
    "cust_nm": (PII_NAME, TAG_PII_MEDIUM),
    "customer_name": (PII_NAME, TAG_PII_MEDIUM),
    "pita_nm": (PII_NAME, TAG_PII_MEDIUM),
    "father_name": (PII_NAME, TAG_PII_MEDIUM),
    "nominee_nm": (PII_NAME, TAG_PII_MEDIUM),
    "counterparty": (PII_NAME, TAG_PII_MEDIUM),
    "employer_nm": (PII_EMPLOYER, TAG_PII_MEDIUM),
    # Contact & Demographics
    "mob_no": (PII_PHONE, TAG_PII_MEDIUM),
    "alt_mob": (PII_PHONE, TAG_PII_MEDIUM),
    "mobile": (PII_PHONE, TAG_PII_MEDIUM),
    "phone": (PII_PHONE, TAG_PII_MEDIUM),
    "us_phone": (PII_PHONE, TAG_PII_MEDIUM),
    "branch_phone": (PII_PHONE, TAG_PII_MEDIUM),
    "emailid": (PII_EMAIL, TAG_PII_MEDIUM),
    "email": (PII_EMAIL, TAG_PII_MEDIUM),
    "branch_email": (PII_EMAIL, TAG_PII_MEDIUM),
    "dob_dt": (PII_DOB, TAG_PII_MEDIUM),
    "dob": (PII_DOB, TAG_PII_MEDIUM),
    "date_of_birth": (PII_DOB, TAG_PII_MEDIUM),
    # Addresses & Postal codes
    "addr": (PII_ADDRESS, TAG_PII_MEDIUM),
    "addr_line1": (PII_ADDRESS, TAG_PII_MEDIUM),
    "addr_line2": (PII_ADDRESS, TAG_PII_MEDIUM),
    "us_addr": (PII_ADDRESS, TAG_PII_MEDIUM),
    "pincode": (PII_ADDRESS, TAG_PII_MEDIUM),
    "us_zip": (PII_ADDRESS, TAG_PII_MEDIUM),
    # Financial amounts & creditworthiness
    "curr_bal": (PII_BALANCE, TAG_FINANCIAL),
    "bal_after": (PII_BALANCE, TAG_FINANCIAL),
    "od_limit_inr": (PII_BALANCE, TAG_FINANCIAL),
    "amount_inr": (PII_BALANCE, TAG_FINANCIAL),
    "amt_requested_inr": (PII_BALANCE, TAG_FINANCIAL),
    "declared_income_inr": (PII_BALANCE, TAG_FINANCIAL),
    "sanctioned_amt_inr": (PII_BALANCE, TAG_FINANCIAL),
    "credit_score": (PII_CREDIT_SCORE, TAG_FINANCIAL),
    # Unstructured / JSON columns that can hold embedded PII
    "kyc_meta": (PII_JSON, TAG_JSON_PII),
    "extra_info": (PII_FREE_TEXT, TAG_FREE_TEXT_PII),
    "narration": (PII_FREE_TEXT, TAG_FREE_TEXT_PII),
    "ticket_text": (PII_FREE_TEXT, TAG_FREE_TEXT_PII),
    "notes": (PII_FREE_TEXT, TAG_FREE_TEXT_PII),
    "remarks": (PII_FREE_TEXT, TAG_FREE_TEXT_PII),
}

# Columns explicitly treated as structural join keys (non-sensitive surrogate IDs)
STRUCTURAL_KEY_COLUMNS = {
    "customer_id",
    "branch_code",
    "kyc_id",
    "card_ref",
    "txn_id",
    "ticket_id",
    "app_id",
}

# Regex patterns for exact-value detection and inline free-text scrubbing.
# Note: Synthetic Aadhaar strings intentionally fail Verhoeff checksums, so we
# validate structural 12-digit formatting rather than rejecting on Verhoeff.
REGEX_PATTERNS: Dict[str, re.Pattern[str]] = {
    PII_CARD: re.compile(r"\b(?:\d[ -]*?){13,19}\b"),
    PII_SSN: re.compile(r"\b(?:(?:9\d{2}|(?!000|666)\d{3})[\s-]\d{2}[\s-]\d{4}|9\d{8})\b"),
    PII_PAN: re.compile(r"\b[A-Za-z]{5}[0-9]{4}[A-Za-z]\b"),
    PII_AADHAAR: re.compile(r"\b\d{4}[\s-]?\d{4}[\s-]?\d{4}\b"),
    PII_EMAIL: re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    PII_UPI: re.compile(r"\b[A-Za-z0-9._-]+@(?:saffronupi|[a-z]{2,15}upi|ok[a-z]+|ybl|ibl|axl)\b", re.IGNORECASE),
    PII_PHONE_IN: re.compile(r"(?<!\d)(?:(?:\+91|0)[\s-]?)?[6-9]\d{4}[\s-]?\d{5}(?!\d)"),
    PII_PHONE_US: re.compile(r"(?<!\d)(?:\+1[\s-]?)?(?:\(\d{3}\)|\d{3})[\s.-]?\d{3}[\s.-]?\d{4}(?!\d)"),
    PII_IFSC: re.compile(r"\bSAFF0[A-Z0-9]{6}\b"),
}

# Exact-cell validation patterns (anchored)
EXACT_VALUE_PATTERNS: List[Tuple[str, str, re.Pattern[str]]] = [
    (PII_SSN, TAG_PII_HIGH, re.compile(r"^(?:9\d{2}|(?!000|666)\d{3})[\s-]?\d{2}[\s-]?\d{4}$")),
    (PII_PAN, TAG_PII_HIGH, re.compile(r"^[A-Z]{5}[0-9]{4}[A-Z]$")),
    (PII_AADHAAR, TAG_PII_HIGH, re.compile(r"^(?:\d{4}|X{4})[\s-]?(?:\d{4}|X{4})[\s-]?\d{4}$")),
    (PII_EMAIL, TAG_PII_MEDIUM, re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")),
    (PII_IFSC, TAG_FINANCIAL, re.compile(r"^SAFF0[A-Z0-9]{6}$")),
    (PII_PHONE, TAG_PII_MEDIUM, re.compile(r"^(?:\+91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}$")),
    (PII_PHONE, TAG_PII_MEDIUM, re.compile(r"^(?:\+1[\s-]?)?(?:\(\d{3}\)|\d{3})[\s.-]?\d{3}[\s.-]?\d{4}$")),
]

# Role -> PII type -> masking strategy
# Strategies:
#   raw           -> original value unchanged
#   partial       -> preserves non-sensitive edge chars / format (e.g. 4111-XXXX-XXXX-1111)
#   redact        -> "[REDACTED]"
#   hash          -> deterministic salted SHA-256 token (preserves join/group analytics)
#   range_band    -> coarse numeric band (e.g. "10K-50K") for Support financial fields
#   scrub_partial -> scrubs embedded PII in free-text/JSON using partial masking
#   scrub_redact  -> scrubs embedded PII in free-text/JSON using redaction tokens
ROLE_POLICY_MATRIX: Dict[str, Dict[str, str]] = {
    "Admin": {
        PII_CARD: "raw",
        PII_SSN: "raw",
        PII_AADHAAR: "raw",
        PII_PAN: "raw",
        PII_ACCOUNT: "raw",
        PII_NAME: "raw",
        PII_PHONE: "raw",
        PII_EMAIL: "raw",
        PII_DOB: "raw",
        PII_ADDRESS: "raw",
        PII_BALANCE: "raw",
        PII_CREDIT_SCORE: "raw",
        PII_IFSC: "raw",
        PII_REFERENCE: "raw",
        PII_EMPLOYER: "raw",
        PII_UPI: "raw",
        PII_FREE_TEXT: "raw",
        PII_JSON: "raw",
    },
    "Support": {
        PII_CARD: "partial",
        PII_SSN: "partial",
        PII_AADHAAR: "partial",
        PII_PAN: "partial",
        PII_ACCOUNT: "partial",
        PII_NAME: "partial",
        PII_PHONE: "partial",
        PII_EMAIL: "partial",
        PII_DOB: "partial",
        PII_ADDRESS: "partial",
        PII_BALANCE: "range_band",
        PII_CREDIT_SCORE: "range_band",
        PII_IFSC: "raw",
        PII_REFERENCE: "partial",
        PII_EMPLOYER: "partial",
        PII_UPI: "partial",
        PII_FREE_TEXT: "scrub_partial",
        PII_JSON: "scrub_partial",
    },
    "Analyst": {
        PII_CARD: "hash",
        PII_SSN: "redact",
        PII_AADHAAR: "redact",
        PII_PAN: "redact",
        PII_ACCOUNT: "hash",
        PII_NAME: "hash",
        PII_PHONE: "hash",
        PII_EMAIL: "hash",
        PII_DOB: "redact",
        PII_ADDRESS: "redact",
        PII_BALANCE: "redact",
        PII_CREDIT_SCORE: "range_band",
        PII_IFSC: "raw",
        PII_REFERENCE: "hash",
        PII_EMPLOYER: "hash",
        PII_UPI: "hash",
        PII_FREE_TEXT: "scrub_redact",
        PII_JSON: "scrub_redact",
    },
}

DEFAULT_HASH_SALT = "saffron-bank-pii-salt-2026"
