"""Tests for automated PII profiler, detector, Luhn/regex rules, and policy.json output."""

from __future__ import annotations

import json
from pathlib import Path

from saffron_masking.config.default_rules import (
    PII_AADHAAR,
    PII_BALANCE,
    PII_CARD,
    PII_EMAIL,
    PII_FREE_TEXT,
    PII_JSON,
    PII_NAME,
    PII_PAN,
    PII_PHONE,
    PII_SSN,
    TAG_FINANCIAL,
    TAG_FREE_TEXT_PII,
    TAG_JSON_PII,
    TAG_PII_HIGH,
    TAG_PII_MEDIUM,
    TAG_PUBLIC,
)
from saffron_masking.engine.adapters import SQLiteAdapter
from saffron_masking.scanner.detector import is_luhn_valid, scan_and_build_policy

DB_PATH = "sql/sqlite/saffron_bank.db"


def test_luhn_validator() -> None:
    assert is_luhn_valid("4111-1111-1111-1111") is True
    assert is_luhn_valid("4111111111111112") is False
    assert is_luhn_valid("0000000000000000") is False
    assert is_luhn_valid("12345") is False


def test_scanner_detects_all_tables_and_nuances(tmp_path: Path) -> None:
    policy_file = tmp_path / "policy.json"
    with SQLiteAdapter(DB_PATH, read_only=True) as adapter:
        policy = scan_and_build_policy(adapter, output_path=policy_file, sample_size=120)

    assert policy_file.exists()
    loaded = json.loads(policy_file.read_text(encoding="utf-8"))
    assert loaded["summary"]["table_count"] == 9

    tables = loaded["tables"]
    assert set(tables.keys()) == {
        "branches",
        "customers",
        "kyc_records",
        "international_customers",
        "accounts",
        "cards",
        "transactions",
        "support_tickets",
        "loan_applications",
    }

    # 1. Uppercase columns on `cards`
    card_cols = tables["cards"]["columns"]
    assert "CARD_NO" in card_cols
    assert card_cols["CARD_NO"]["pii_type"] == PII_CARD
    assert card_cols["CARD_NO"]["sensitivity_tag"] == TAG_PII_HIGH
    assert "luhn_check" in card_cols["CARD_NO"]["detection_sources"]
    assert card_cols["NAME_ON_CARD"]["pii_type"] == PII_NAME
    assert card_cols["CREDIT_LIMIT"]["sensitivity_tag"] == TAG_FINANCIAL
    assert card_cols["OUTSTANDING_AMT"]["pii_type"] == PII_BALANCE

    # 2. Abbreviated & multilingual columns on `customers`
    cust_cols = tables["customers"]["columns"]
    assert cust_cols["cust_nm"]["pii_type"] == PII_NAME
    assert cust_cols["pita_nm"]["pii_type"] == PII_NAME
    assert cust_cols["mob_no"]["pii_type"] == PII_PHONE
    assert cust_cols["alt_mob"]["pii_type"] == PII_PHONE
    assert cust_cols["emailid"]["pii_type"] == PII_EMAIL
    assert cust_cols["dob_dt"]["sensitivity_tag"] == TAG_PII_MEDIUM

    # 3. Synthetic Aadhaar (fails Verhoeff) & PAN on `kyc_records` + JSON kyc_meta
    kyc_cols = tables["kyc_records"]["columns"]
    assert kyc_cols["pan_no"]["pii_type"] == PII_PAN
    assert kyc_cols["pan_no"]["sensitivity_tag"] == TAG_PII_HIGH
    assert kyc_cols["aadhaar_no"]["pii_type"] == PII_AADHAAR
    assert kyc_cols["aadhaar_no"]["sensitivity_tag"] == TAG_PII_HIGH
    assert kyc_cols["kyc_meta"]["pii_type"] == PII_JSON
    assert kyc_cols["kyc_meta"]["sensitivity_tag"] == TAG_JSON_PII
    assert len(kyc_cols["kyc_meta"]["embedded_pii_types"]) >= 2

    # 4. International SSN (900-999) and US phone (555-01xx)
    intl_cols = tables["international_customers"]["columns"]
    assert intl_cols["ssn"]["pii_type"] == PII_SSN
    assert intl_cols["ssn"]["sensitivity_tag"] == TAG_PII_HIGH
    assert intl_cols["us_phone"]["pii_type"] == PII_PHONE

    # 5. Free-text Hinglish + emoji embedded PII scanning
    tkt_cols = tables["support_tickets"]["columns"]
    assert tkt_cols["ticket_text"]["pii_type"] == PII_FREE_TEXT
    assert tkt_cols["ticket_text"]["sensitivity_tag"] == TAG_FREE_TEXT_PII
    assert PII_CARD in tkt_cols["ticket_text"]["embedded_pii_types"]
    assert PII_PHONE in tkt_cols["ticket_text"]["embedded_pii_types"]

    txn_cols = tables["transactions"]["columns"]
    assert txn_cols["narration"]["sensitivity_tag"] == TAG_FREE_TEXT_PII
    assert txn_cols["bal_after"]["sensitivity_tag"] == TAG_FINANCIAL

    # 6. Unknown column `loan_applications.col_7` contains sparse PAN values (92.5% NULL)
    loan_cols = tables["loan_applications"]["columns"]
    assert loan_cols["col_7"]["pii_type"] == PII_PAN
    assert loan_cols["col_7"]["sensitivity_tag"] == TAG_PII_HIGH
    assert "regex:PAN" in loan_cols["col_7"]["detection_sources"]
