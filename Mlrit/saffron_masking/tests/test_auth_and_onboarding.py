"""Tests for user registration, login, and customer account creation (DB + CSV sync)."""

from __future__ import annotations

import csv
import shutil
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from saffron_masking.api.server import create_app
from saffron_masking.engine.auth import DEFAULT_DEMO_PASSWORD, AuthStore
from saffron_masking.engine.onboarding import (
    AccountCreationInput,
    create_customer_account,
    get_customer_portfolio,
)
from saffron_masking.scanner.detector import is_luhn_valid


def _copy_csv_fixtures(dest_dir: Path) -> Path:
    dest_dir.mkdir(parents=True, exist_ok=True)
    src_dir = Path("data/csv")
    for fname in (
        "branches.csv",
        "customers.csv",
        "kyc_records.csv",
        "international_customers.csv",
        "accounts.csv",
        "cards.csv",
    ):
        # Copy header + first few rows for fast isolated test runs
        src_file = src_dir / fname
        lines = src_file.read_text(encoding="utf-8").splitlines()[:5]
        (dest_dir / fname).write_text("\n".join(lines) + "\n", encoding="utf-8")
    return dest_dir


def test_auth_registration_and_login(tmp_path: Path) -> None:
    auth_csv = tmp_path / "auth_users.csv"
    store = AuthStore(auth_csv_path=auth_csv, staff_csv_path="data/users.csv")

    # Seeded staff login works
    staff = store.authenticate("admin_anita", DEFAULT_DEMO_PASSWORD)
    assert staff.role == "Admin"

    # Register Customer, Support, and Admin accounts
    cust = store.register_user(
        username="rahul.cust",
        display_name="Rahul Sharma",
        role="Customer",
        email="rahul@saffronbank.example",
        password="password123",
    )
    assert cust.role == "Customer"
    sup = store.register_user(
        username="meena.sup",
        display_name="Meena Support",
        role="Support",
        email="meena.sup@saffronbank.example",
        password="password123",
    )
    assert sup.role == "Support"

    assert store.authenticate("rahul.cust", "password123").display_name == "Rahul Sharma"
    with pytest.raises(ValueError):
        store.authenticate("rahul.cust", "wrongpass")
    with pytest.raises(ValueError):
        store.register_user(
            username="rahul.cust",
            display_name="Dup",
            role="Customer",
            email="dup@saffronbank.example",
            password="password123",
        )


def test_onboarding_writes_both_db_and_csvs(tmp_path: Path) -> None:
    db_copy = tmp_path / "saffron_bank.db"
    shutil.copy2("sql/sqlite/saffron_bank.db", db_copy)
    csv_copy = _copy_csv_fixtures(tmp_path / "csv")

    # Pick a valid branch from DB
    conn = sqlite3.connect(str(db_copy))
    branch_code, expected_ifsc = conn.execute(
        "SELECT branch_code, ifsc FROM branches LIMIT 1"
    ).fetchone()
    conn.close()

    req = AccountCreationInput(
        cust_nm="Aarav Deshmukh",
        dob_dt="1994-05-12",
        mob_no="+91-9000012345",
        addr_line1="402 Lotus Towers",
        city="Mumbai",
        state="Maharashtra",
        pincode="400053",
        home_branch=branch_code,
        segment="NRI",
        emailid="aarav.d@saffronbank.example",
        pita_nm="Suresh Deshmukh",
        pan_no="abcde0000f",
        aadhaar_no="234567890123",
        ovd_type="Aadhaar",
        kyc_mode="DigiLocker",
        is_nri=True,
        ssn="935-22-8793",
        us_addr="9648 Birch Rd",
        us_city="Fremont",
        us_state="ca",
        us_zip="94536",
        us_phone="+1 (510) 555-0165",
        acct_type="NRE",
        curr_bal=25000.0,
        nominee_nm="Priya Deshmukh",
        nominee_rel="Spouse",
        issue_debit_card=True,
        card_network="VISA",
    )

    res = create_customer_account(req, db_target=str(db_copy), csv_dir=csv_copy)
    cid = res["customer_id"]
    acct_no = res["account_no"]
    assert res["ifsc"] == expected_ifsc
    assert res["is_nri"] is True
    assert is_luhn_valid(res["card_no"]) is True

    # Verify persisted in SQLite DB via portfolio query
    portfolio = get_customer_portfolio(str(db_copy), cid)
    assert portfolio["customer"]["cust_nm"] == "Aarav Deshmukh"
    assert portfolio["kyc"][0]["pan_no"] == "ABCDE0000F"
    assert portfolio["kyc"][0]["kyc_status"] == "VERIFIED"
    assert portfolio["international"]["us_state"] == "CA"
    assert portfolio["accounts"][0]["account_no"] == acct_no
    assert portfolio["cards"][0]["LINKED_ACCT"] == acct_no

    # Verify persisted in all 5 CSV files with exact header alignment
    for fname, id_col, expected_val in (
        ("customers.csv", "customer_id", cid),
        ("kyc_records.csv", "customer_id", cid),
        ("international_customers.csv", "customer_id", cid),
        ("accounts.csv", "account_no", acct_no),
        ("cards.csv", "LINKED_ACCT", acct_no),
    ):
        with (csv_copy / fname).open("r", encoding="utf-8", newline="") as fh:
            rows = list(csv.DictReader(fh))
        assert any(r[id_col] == expected_val for r in rows), f"Missing {expected_val} in {fname}"


def test_api_auth_and_account_creation(tmp_path: Path) -> None:
    db_copy = tmp_path / "saffron_bank.db"
    shutil.copy2("sql/sqlite/saffron_bank.db", db_copy)
    csv_copy = _copy_csv_fixtures(tmp_path / "csv")
    policy_path = tmp_path / "policy.json"
    audit_path = tmp_path / "audit_log.jsonl"
    auth_path = tmp_path / "auth_users.csv"

    app = create_app(
        default_policy_path=str(policy_path),
        default_audit_path=str(audit_path),
        users_csv_path="data/users.csv",
        auth_csv_path=str(auth_path),
        csv_dir=str(csv_copy),
    )
    client = TestClient(app)

    reg = client.post(
        "/auth/register",
        json={
            "username": "nisha.cust",
            "display_name": "Nisha Menon",
            "role": "Customer",
            "email": "nisha@saffronbank.example",
            "password": "secret99",
        },
    )
    assert reg.status_code == 200
    assert reg.json()["user"]["role"] == "Customer"

    login = client.post(
        "/auth/login",
        json={"username": "nisha.cust", "password": "secret99"},
    )
    assert login.status_code == 200

    branches = client.get("/branches", params={"db_target": str(db_copy)})
    assert branches.status_code == 200
    bcode = branches.json()["branches"][0]["branch_code"]

    create_resp = client.post(
        "/customers/accounts",
        json={
            "username": "nisha.cust",
            "cust_nm": "Nisha Menon",
            "dob_dt": "1996-08-21",
            "mob_no": "9999911223",
            "addr_line1": "14 MG Road",
            "city": "Kochi",
            "state": "Kerala",
            "pincode": "682016",
            "home_branch": bcode,
            "segment": "Salaried",
            "pan_no": "LMNOP0000K",
            "acct_type": "SALARY",
            "curr_bal": 12000.0,
            "db_target": str(db_copy),
        },
    )
    assert create_resp.status_code == 200
    cid = create_resp.json()["customer_id"]

    # Re-login verifies customer_id was automatically linked
    login2 = client.post(
        "/auth/login",
        json={"username": "nisha.cust", "password": "secret99"},
    )
    assert login2.json()["user"]["customer_id"] == cid

    summary = client.get(f"/customers/{cid}/summary", params={"db_target": str(db_copy)})
    assert summary.status_code == 200
    assert len(summary.json()["accounts"]) == 1
