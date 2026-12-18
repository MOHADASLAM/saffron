"""Generate a synthetic SQLite demo database matching the Saffron Bank schema.

Run this if `sql/sqlite/saffron_bank.db` is not already present. It creates all
9 tables with exact column names, types, uppercase `cards` columns, leading-zero
identifiers, NULLs, Hinglish/emoji free text, JSON metadata, and synthetic PII.
"""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
from pathlib import Path


SCHEMA_SQL = """
PRAGMA foreign_keys = OFF;

DROP TABLE IF EXISTS transactions;
DROP TABLE IF EXISTS cards;
DROP TABLE IF EXISTS accounts;
DROP TABLE IF EXISTS kyc_records;
DROP TABLE IF EXISTS international_customers;
DROP TABLE IF EXISTS support_tickets;
DROP TABLE IF EXISTS loan_applications;
DROP TABLE IF EXISTS customers;
DROP TABLE IF EXISTS branches;

CREATE TABLE branches (
    branch_code VARCHAR(6) NOT NULL PRIMARY KEY,
    ifsc VARCHAR(11) NOT NULL UNIQUE,
    branch_nm VARCHAR(80) NOT NULL,
    addr VARCHAR(160) NOT NULL,
    city VARCHAR(40) NOT NULL,
    state VARCHAR(40) NOT NULL,
    pincode VARCHAR(6) NOT NULL,
    branch_phone VARCHAR(20) NOT NULL,
    branch_email VARCHAR(80) NOT NULL,
    region VARCHAR(16) NOT NULL,
    opened_on DATE NOT NULL
);

CREATE TABLE customers (
    customer_id VARCHAR(16) NOT NULL PRIMARY KEY,
    cust_nm VARCHAR(80) NOT NULL,
    gender VARCHAR(8),
    dob_dt DATE NOT NULL,
    mob_no VARCHAR(20) NOT NULL,
    emailid VARCHAR(80),
    addr_line1 VARCHAR(120) NOT NULL,
    addr_line2 VARCHAR(120),
    city VARCHAR(40) NOT NULL,
    state VARCHAR(40) NOT NULL,
    pincode VARCHAR(6) NOT NULL,
    pita_nm VARCHAR(80),
    alt_mob VARCHAR(20),
    occupation VARCHAR(40),
    segment VARCHAR(20) NOT NULL,
    risk_cat VARCHAR(8) NOT NULL,
    home_branch VARCHAR(6) NOT NULL REFERENCES branches(branch_code),
    customer_since DATE NOT NULL,
    preferred_lang VARCHAR(12),
    last_login_ts TIMESTAMP
);

CREATE TABLE kyc_records (
    kyc_id VARCHAR(16) NOT NULL PRIMARY KEY,
    customer_id VARCHAR(16) NOT NULL REFERENCES customers(customer_id),
    pan_no VARCHAR(10),
    aadhaar_no VARCHAR(16),
    ovd_type VARCHAR(30),
    kyc_status VARCHAR(12) NOT NULL,
    kyc_mode VARCHAR(16) NOT NULL,
    verified_on DATE,
    verified_by VARCHAR(12),
    next_review_dt DATE,
    kyc_meta TEXT
);

CREATE TABLE international_customers (
    customer_id VARCHAR(16) NOT NULL PRIMARY KEY REFERENCES customers(customer_id),
    ssn VARCHAR(11) NOT NULL,
    us_addr VARCHAR(120) NOT NULL,
    us_city VARCHAR(40) NOT NULL,
    us_state VARCHAR(2) NOT NULL,
    us_zip VARCHAR(10) NOT NULL,
    us_phone VARCHAR(24),
    residency_status VARCHAR(20) NOT NULL,
    fatca_flag VARCHAR(1) NOT NULL,
    tax_form VARCHAR(8) NOT NULL,
    tin_country VARCHAR(2) NOT NULL,
    fatca_reported_on DATE
);

CREATE TABLE accounts (
    account_no VARCHAR(16) NOT NULL PRIMARY KEY,
    customer_id VARCHAR(16) NOT NULL REFERENCES customers(customer_id),
    branch_code VARCHAR(6) NOT NULL REFERENCES branches(branch_code),
    ifsc VARCHAR(11) NOT NULL,
    acct_type VARCHAR(12) NOT NULL,
    curr_bal DECIMAL(15,2) NOT NULL,
    open_dt DATE NOT NULL,
    acct_status VARCHAR(10) NOT NULL,
    nominee_nm VARCHAR(80),
    nominee_rel VARCHAR(20),
    od_limit_inr DECIMAL(15,2),
    int_rate_pct DECIMAL(5,2) NOT NULL,
    extra_info TEXT,
    last_txn_dt DATE
);

CREATE TABLE cards (
    CARD_REF VARCHAR(16) NOT NULL PRIMARY KEY,
    CUSTOMER_ID VARCHAR(16) NOT NULL REFERENCES customers(customer_id),
    LINKED_ACCT VARCHAR(16) REFERENCES accounts(account_no),
    CARD_NO VARCHAR(19) NOT NULL,
    CARD_NETWORK VARCHAR(12) NOT NULL,
    CARD_TYPE VARCHAR(8) NOT NULL,
    CARD_VARIANT VARCHAR(12) NOT NULL,
    NAME_ON_CARD VARCHAR(26) NOT NULL,
    EXP_MM INTEGER NOT NULL,
    EXP_YYYY INTEGER NOT NULL,
    CREDIT_LIMIT DECIMAL(15,2),
    OUTSTANDING_AMT DECIMAL(15,2),
    CARD_STATUS VARCHAR(12) NOT NULL,
    ISSUED_ON DATE NOT NULL
);

CREATE TABLE transactions (
    txn_id VARCHAR(16) NOT NULL PRIMARY KEY,
    account_no VARCHAR(16) NOT NULL REFERENCES accounts(account_no),
    txn_ts TIMESTAMP NOT NULL,
    amount_inr DECIMAL(15,2) NOT NULL,
    dr_cr VARCHAR(2) NOT NULL,
    channel VARCHAR(12) NOT NULL,
    counterparty VARCHAR(80),
    narration TEXT NOT NULL,
    ref_no VARCHAR(24),
    rrn VARCHAR(12),
    bal_after DECIMAL(15,2),
    txn_status VARCHAR(10) NOT NULL
);

CREATE TABLE support_tickets (
    ticket_id VARCHAR(16) NOT NULL PRIMARY KEY,
    customer_id VARCHAR(16) REFERENCES customers(customer_id),
    created_ts TIMESTAMP NOT NULL,
    channel VARCHAR(16) NOT NULL,
    category VARCHAR(32) NOT NULL,
    priority VARCHAR(8) NOT NULL,
    ticket_text TEXT NOT NULL,
    notes TEXT,
    status VARCHAR(12) NOT NULL,
    resolved_ts TIMESTAMP,
    assigned_to VARCHAR(20)
);

CREATE TABLE loan_applications (
    app_id VARCHAR(16) NOT NULL PRIMARY KEY,
    customer_id VARCHAR(16) NOT NULL REFERENCES customers(customer_id),
    loan_type VARCHAR(16) NOT NULL,
    applied_on DATE NOT NULL,
    amt_requested_inr DECIMAL(15,2) NOT NULL,
    tenure_mths INTEGER NOT NULL,
    declared_income_inr DECIMAL(15,2),
    employer_nm VARCHAR(60),
    emp_type VARCHAR(16) NOT NULL,
    credit_score INTEGER,
    decision VARCHAR(12) NOT NULL,
    sanctioned_amt_inr DECIMAL(15,2),
    roi_pct DECIMAL(5,2),
    col_7 VARCHAR(12),
    remarks TEXT
);
"""


def make_luhn_card(prefix15: str) -> str:
    """Compute final Luhn check digit for a 15-digit prefix -> 16-digit card."""
    digits = [int(c) for c in prefix15]
    total = 0
    # From rightmost of the 15 digits (index 14), odd positions get doubled
    for idx, d in enumerate(reversed(digits)):
        if idx % 2 == 0:
            doubled = d * 2
            total += doubled - 9 if doubled > 9 else doubled
        else:
            total += d
    check = (10 - (total % 10)) % 10
    return prefix15 + str(check)


def make_non_verhoeff_aadhaar(base11: str) -> str:
    """Return a 12-digit string guaranteed to fail Verhoeff check digit."""
    # Verhoeff tables
    d_table = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
        [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
        [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
        [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
        [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
        [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
        [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
        [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
        [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
        [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
    ]
    p_table = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
        [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
        [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
        [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
        [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
        [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
        [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
        [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
    ]
    inv_table = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9]
    c = 0
    for i, ch in enumerate(reversed(base11)):
        c = d_table[c][p_table[(i + 1) % 8][int(ch)]]
    valid_check = inv_table[c]
    invalid_check = (valid_check + 1) % 10
    return base11 + str(invalid_check)


def seed_database(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    if db_path.exists():
        db_path.unlink()

    conn = sqlite3.connect(str(db_path))
    try:
        conn.executescript(SCHEMA_SQL)

        branches = [
            ("000101", "SAFF0000101", "Mumbai Fort Main", "14 Horniman Circle", "Mumbai", "Maharashtra", "400001", "9000010101", "fort@saffronbank.example", "WEST", "2012-04-01"),
            ("000204", "SAFF0000204", "Bengaluru Indiranagar", "100 Feet Road, HAL 2nd Stage", "Bengaluru", "Karnataka", "056038", "9000020204", "indiranagar@saffronbank.example", "SOUTH", "2015-08-19"),
            ("000309", "SAFF0000309", "New Delhi Connaught", "B-22 Inner Circle", "New Delhi", "Delhi", "110001", "9999930309", "cp@saffronbank.example", "NORTH", "2014-01-10"),
        ]
        conn.executemany(
            "INSERT INTO branches VALUES (?,?,?,?,?,?,?,?,?,?,?)", branches
        )

        customers = [
            ("CUST0001", "Rohan Deshmukh", "M", "1989-07-14", "9000012345", "rohan.deshmukh@saffronbank.example", "Flat 402 Lotus Towers", "Andheri West", "Mumbai", "Maharashtra", "400053", "Suresh Deshmukh", "9999912345", "Software Engineer", "RETAIL", "LOW", "000101", "2018-03-11", "en", "2026-09-29T10:15:00"),
            ("CUST0002", "Neha Kulkarni", "F", "1992-11-03", "+91-9999923456", "neha.k@mail.example", "28 MG Road", None, "Bengaluru", "Karnataka", "056001", "Prakash Kulkarni", None, "Product Manager", "PRIME", "LOW", "000204", "2019-06-21", "hi", "2026-09-28T18:40:12"),
            ("CUST0003", "Siddharth Nair", "M", "1984-02-25", "9000054321", None, "901 Bayview Ave", "Apt 4B", "New Delhi", "Delhi", "110001", None, "9000088899", "Consultant", "NRI", "MED", "000309", "2016-11-05", "en", "2026-09-30T08:05:44"),
            ("CUST0004", "Aarti Sharma", "F", "1995-05-19", "9999977711", "aarti.sharma@demo.example", "12 Park Street", "Floor 3", "Mumbai", "Maharashtra", "400001", "Ramesh Sharma", None, "Doctor", "RETAIL", "LOW", "000101", "2021-02-14", "hi", None),
            ("CUST0005", "Karan Malhotra", "M", "1978-09-30", "9000099988", "karan.m@saffronbank.example", "77 Golf Course Rd", None, "New Delhi", "Delhi", "110003", "Vijay Malhotra", "9999911122", "Business Owner", "HNI", "HIGH", "000309", "2015-05-01", "en", "2026-09-25T21:11:09"),
        ]
        conn.executemany(
            "INSERT INTO customers VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            customers,
        )

        kyc_rows = [
            ("KYC0001", "CUST0001", "ABCDE0000F", make_non_verhoeff_aadhaar("23456789012"), "AADHAAR", "VERIFIED", "EKYC", "2022-01-15", "EMP101", "2028-01-15", json.dumps({"pan": "ABCDE0000F", "mob": "9000012345", "note": "Verified via Aadhaar eKYC ✅"})),
            ("KYC0002", "CUST0002", "PQRSX0000L", make_non_verhoeff_aadhaar("34567890123"), "PAN", "VERIFIED", "VIDEO_KYC", "2023-04-10", "EMP104", "2027-04-10", json.dumps({"email": "neha.k@mail.example", "aadhaar": make_non_verhoeff_aadhaar("34567890123"), "lang": "hinglish"})),
            ("KYC0003", "CUST0003", "LMNOP0000K", None, "PASSPORT", "PENDING", "BRANCH", None, None, "2026-12-01", json.dumps({"ssn": "912-34-5678", "us_phone": "555-0142", "remarks": "NRI doc pending"})),
            ("KYC0004", "CUST0004", None, make_non_verhoeff_aadhaar("45678901234"), "AADHAAR", "VERIFIED", "EKYC", "2024-08-20", "EMP109", "2029-08-20", None),
            ("KYC0005", "CUST0005", "ZXCVB0000M", "4567 8901 2349", "PAN", "VERIFIED", "BRANCH", "2020-11-11", "EMP101", "2026-11-11", json.dumps({"card_hint": make_luhn_card("411111111111111"), "officer": "EMP101"})),
        ]
        conn.executemany(
            "INSERT INTO kyc_records VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            kyc_rows,
        )

        intl_rows = [
            ("CUST0003", "912-34-5678", "901 Bayview Ave Apt 4B", "Fremont", "CA", "94538", "555-0142", "H1B", "Y", "W-8BEN", "US", "2026-01-31"),
            ("CUST0005", "987-65-4321", "440 Elm St Suite 9", "Edison", "NJ", "08817", "555-0188", "GC", "Y", "W-9", "US", "2026-02-15"),
        ]
        conn.executemany(
            "INSERT INTO international_customers VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            intl_rows,
        )

        accounts = [
            ("000100004521", "CUST0001", "000101", "SAFF0000101", "SAVINGS", 13652.30, "2018-03-11", "ACTIVE", "Meera Deshmukh", "SPOUSE", 0.00, 3.50, "Salary acct; contact 9000012345 or rohan.deshmukh@saffronbank.example", "2026-09-29"),
            ("000200008812", "CUST0002", "000204", "SAFF0000204", "SALARY", 245890.75, "2019-06-21", "ACTIVE", "Prakash Kulkarni", "FATHER", 25000.00, 3.75, "Migrated from legacy CBS; PAN PQRSX0000L", "2026-09-28"),
            ("000300009901", "CUST0003", "000309", "SAFF0000309", "NRE", 892340.00, "2016-11-05", "ACTIVE", None, None, None, 4.00, "NRI wire acct; US tel 555-0142 🙏", "2026-09-27"),
            ("000100007733", "CUST0004", "000101", "SAFF0000101", "SAVINGS", 51200.50, "2021-02-14", "ACTIVE", "Ramesh Sharma", "FATHER", 0.00, 3.50, None, "2026-09-20"),
            ("000300001122", "CUST0005", "000309", "SAFF0000309", "CURRENT", 1540200.00, "2015-05-01", "ACTIVE", "Ritu Malhotra", "SPOUSE", 500000.00, 0.00, "HNI priority; alt 9999911122", "2026-09-25"),
        ]
        conn.executemany(
            "INSERT INTO accounts VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            accounts,
        )

        card1 = make_luhn_card("411111111111111")
        card2 = make_luhn_card("555555555555444")
        card3 = make_luhn_card("411111222233334")
        card4 = make_luhn_card("555555123456789")
        cards = [
            ("CARD0001", "CUST0001", "000100004521", f"{card1[:4]}-{card1[4:8]}-{card1[8:12]}-{card1[12:]}", "VISA", "CREDIT", "PLATINUM", "ROHAN DESHMUKH", 11, 2028, 200000.00, 34210.50, "ACTIVE", "2023-11-01"),
            ("CARD0002", "CUST0002", "000200008812", card2, "MASTERCARD", "DEBIT", "CLASSIC", "NEHA KULKARNI", 6, 2029, None, None, "ACTIVE", "2024-06-15"),
            ("CARD0003", "CUST0003", "000300009901", f"{card3[:4]} {card3[4:8]} {card3[8:12]} {card3[12:]}", "VISA", "CREDIT", "SIGNATURE", "SIDDHARTH NAIR", 9, 2027, 500000.00, 128400.00, "ACTIVE", "2022-09-10"),
            ("CARD0004", "CUST0005", "000300001122", card4, "MASTERCARD", "CREDIT", "WORLD", "KARAN MALHOTRA", 12, 2030, 1000000.00, 0.00, "BLOCKED", "2025-01-20"),
        ]
        conn.executemany(
            "INSERT INTO cards VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            cards,
        )

        txns = [
            ("TXN0001", "000100004521", "2026-09-29T10:12:00", 1450.00, "DR", "UPI", "Swiggy Instamart", "UPI/rohan@saffronupi paid grocery bill 🛒", "REF99887766", "001234567890", 13652.30, "SUCCESS"),
            ("TXN0002", "000200008812", "2026-09-28T14:22:10", 85000.00, "CR", "NEFT", "TechCorp India Pvt Ltd", "NEFT salary credit; call 9999923456 if issue", "NEFT20260928001", "009876543210", 245890.75, "SUCCESS"),
            ("TXN0003", "000300009901", "2026-09-27T09:05:33", 45000.00, "DR", "CARD", "Delta Airlines", f"Card {card3} intl booking", "CRD77665544", "000112233445", 892340.00, "SUCCESS"),
            ("TXN0004", "000100007733", "2026-09-20T16:45:00", 5000.00, "DR", "IMPS", "Ramesh Sharma", "IMPS family transfer mobile 9999977711", "IMPS55443322", "005544332211", 51200.50, "SUCCESS"),
            ("TXN0005", "000300001122", "2026-09-25T11:30:00", 120000.00, "CR", "RTGS", "Apex Distributors", "RTGS settlement email karan.m@saffronbank.example", "RTGS11223344", "007788990011", 1540200.00, "SUCCESS"),
        ]
        conn.executemany(
            "INSERT INTO transactions VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            txns,
        )

        tickets = [
            ("TKT0001", "CUST0001", "2026-09-29T11:00:00", "CHAT", "CARD_DISPUTE", "HIGH", f"Bhai mera card {card1[:4]}-{card1[4:8]}-{card1[8:12]}-{card1[12:]} pe double charge hua 😅 pls call 9000012345", "Verified rohan.deshmukh@saffronbank.example", "OPEN", None, "priya.nair"),
            ("TKT0002", "CUST0002", "2026-09-28T15:10:00", "EMAIL", "KYC_UPDATE", "MEDIUM", "Pls update PAN PQRSX0000L and email neha.k@mail.example asap", "Aadhaar copy received", "RESOLVED", "2026-09-28T17:00:00", "rohit.verma"),
            ("TKT0003", "CUST0003", "2026-09-27T20:30:00", "PHONE", "NRI_TAX", "HIGH", "Need W-8BEN update, SSN 912-34-5678 and US no 555-0142", None, "IN_PROGRESS", None, "sneha.iyer"),
        ]
        conn.executemany(
            "INSERT INTO support_tickets VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            tickets,
        )

        loans = [
            ("LN0001", "CUST0001", "HOME", "2026-05-10", 4500000.00, 240, 2400000.00, "Nimbus Systems Ltd", "SALARIED", 785, "APPROVED", 4200000.00, 8.65, "MIG_V2", "Clean credit history"),
            ("LN0002", "CUST0002", "PERSONAL", "2026-07-18", 500000.00, 36, 1800000.00, "FinEdge Labs", "SALARIED", 760, "APPROVED", 500000.00, 11.20, "MIG_V2", None),
            ("LN0003", "CUST0005", "BUSINESS", "2026-08-22", 15000000.00, 60, 8500000.00, "Malhotra Exports", "SELF_EMP", 710, "PENDING", None, None, "LEGACY_9", "Check PAN ZXCVB0000M"),
        ]
        conn.executemany(
            "INSERT INTO loan_applications VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            loans,
        )

        conn.commit()
    finally:
        conn.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Seed synthetic Saffron Bank SQLite DB.")
    parser.add_argument(
        "--out",
        default="sql/sqlite/saffron_bank.db",
        help="Output SQLite database path",
    )
    args = parser.parse_args()
    seed_database(Path(args.out))
    print(f"Seeded synthetic Saffron Bank SQLite DB at {args.out}")
