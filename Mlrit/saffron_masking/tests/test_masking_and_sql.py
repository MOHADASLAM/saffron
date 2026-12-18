"""Tests for SQL guard, role-based masking, type/NULL preservation, and FastAPI endpoints."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from saffron_masking.api.server import create_app
from saffron_masking.engine.adapters import SQLiteAdapter
from saffron_masking.engine.masker import mask_rows
from saffron_masking.engine.sql_guard import SQLGuardError, validate_and_rewrite_sql
from saffron_masking.scanner.detector import scan_and_build_policy

DB_PATH = "sql/sqlite/saffron_bank.db"


@pytest.fixture(scope="module")
def policy() -> dict:
    with SQLiteAdapter(DB_PATH, read_only=True) as adapter:
        return scan_and_build_policy(adapter, output_path=None, sample_size=120)


@pytest.mark.parametrize(
    "bad_sql",
    [
        "UPDATE customers SET mob_no = '0000000000'",
        "DELETE FROM cards WHERE CARD_REF = 'CARD0001'",
        "DROP TABLE transactions",
        "INSERT INTO branches (branch_code) VALUES ('999999')",
        "ALTER TABLE customers ADD COLUMN hack TEXT",
        "PRAGMA writable_schema = ON",
        "SELECT * FROM customers; DROP TABLE customers;",
    ],
)
def test_sql_guard_blocks_non_select(bad_sql: str, policy: dict) -> None:
    with pytest.raises(SQLGuardError):
        validate_and_rewrite_sql(bad_sql, policy, dialect="sqlite")


def test_select_star_join_and_alias_anti_bypass(policy: dict) -> None:
    sql = (
        "SELECT c.cust_nm AS cname, cd.CARD_NO AS secret_card, "
        "SUBSTR(k.pan_no, 1, 10) AS leaked_pan, COUNT(*) AS total_rows "
        "FROM customers c "
        "JOIN cards cd ON c.customer_id = cd.CUSTOMER_ID "
        "JOIN kyc_records k ON c.customer_id = k.customer_id "
        "GROUP BY c.cust_nm, cd.CARD_NO, k.pan_no"
    )
    guarded = validate_and_rewrite_sql(sql, policy, dialect="sqlite")
    assert guarded.column_policies["cname"]["pii_type"] == "FULL_NAME"
    assert guarded.column_policies["secret_card"]["pii_type"] == "CARD_NUMBER"
    assert guarded.column_policies["leaked_pan"]["pii_type"] == "PAN"
    assert guarded.column_policies["total_rows"]["pii_type"] is None

    # Also test SELECT * expansion + Postgres double-quote generation
    star_guarded = validate_and_rewrite_sql(
        "SELECT * FROM cards", policy, dialect="postgres"
    )
    assert '"CARD_NO"' in star_guarded.rewritten_sql
    assert "CARD_NO" in star_guarded.column_policies


def test_role_masking_and_type_null_preservation(policy: dict) -> None:
    sql = (
        "SELECT c.customer_id, c.cust_nm, c.mob_no, c.emailid, c.alt_mob, "
        "a.account_no, a.curr_bal, cd.CARD_NO, k.pan_no, k.aadhaar_no, k.kyc_meta "
        "FROM customers c "
        "JOIN accounts a ON c.customer_id = a.customer_id "
        "JOIN cards cd ON c.customer_id = cd.CUSTOMER_ID "
        "JOIN kyc_records k ON c.customer_id = k.customer_id "
        "ORDER BY c.customer_id LIMIT 20"
    )
    guarded = validate_and_rewrite_sql(sql, policy, dialect="sqlite")
    with SQLiteAdapter(DB_PATH, read_only=True) as adapter:
        _, raw_rows = adapter.execute_select(guarded.rewritten_sql)

    assert len(raw_rows) > 0

    # Admin: exact unmasked values & string account_no intact
    admin_rows = mask_rows(raw_rows, guarded.column_policies, role="Admin")
    assert admin_rows[0]["account_no"] == raw_rows[0]["account_no"]
    assert any(r["pincode"] is not None for r in mask_rows(
        [{"pincode": "056038"}],
        {"pincode": policy["tables"]["branches"]["columns"]["pincode"]},
        role="Admin",
    ))

    # Support: partial masking (4111-XXXX-XXXX-1111 style), JSON stays valid JSON, NULL stays None
    support_rows = mask_rows(raw_rows, guarded.column_policies, role="Support")
    for raw_r, sup_r in zip(raw_rows, support_rows):
        assert re.match(r"^\d{4}-XXXX-XXXX-\d{4}$", sup_r["CARD_NO"])
        assert sup_r["aadhaar_no"] is None or sup_r["aadhaar_no"].startswith("XXXX-XXXX-")
        assert sup_r["account_no"].startswith("X")
        if raw_r["alt_mob"] is None:
            assert sup_r["alt_mob"] is None
        if raw_r["kyc_meta"] is not None:
            parsed = json.loads(sup_r["kyc_meta"])
            assert isinstance(parsed, dict)

    # Analyst: hashes for joinable IDs, [REDACTED] for direct PII & balances, NULL stays None
    analyst_rows = mask_rows(raw_rows, guarded.column_policies, role="Analyst")
    for raw_r, ana_r in zip(raw_rows, analyst_rows):
        assert ana_r["CARD_NO"].startswith("HASH_")
        assert ana_r["account_no"].startswith("HASH_")
        assert ana_r["curr_bal"] == "[REDACTED]"
        if raw_r["pan_no"] is not None:
            assert ana_r["pan_no"] == "[REDACTED]"
        if raw_r["alt_mob"] is None:
            assert ana_r["alt_mob"] is None


def test_hinglish_emoji_free_text_scrubbing(policy: dict) -> None:
    sql = (
        "SELECT ticket_id, ticket_text, notes FROM support_tickets "
        "WHERE ticket_text LIKE '%Card number 5105%' OR ticket_text LIKE '%PAN NO%' "
        "ORDER BY ticket_id LIMIT 10"
    )
    guarded = validate_and_rewrite_sql(sql, policy, dialect="sqlite")
    with SQLiteAdapter(DB_PATH, read_only=True) as adapter:
        _, raw_rows = adapter.execute_select(guarded.rewritten_sql)

    assert len(raw_rows) > 0
    support_rows = mask_rows(raw_rows, guarded.column_policies, role="Support")
    analyst_rows = mask_rows(raw_rows, guarded.column_policies, role="Analyst")

    combined_raw = "\n".join(r["ticket_text"] for r in raw_rows)
    combined_sup = "\n".join(r["ticket_text"] for r in support_rows)
    combined_ana = "\n".join(r["ticket_text"] for r in analyst_rows)

    # Verify emojis/Hinglish prose survive while card, PAN (even lowercase), phones (0-prefixed/+91-), and accounts are masked
    assert "🙏" in combined_sup
    assert "5105-1051-5815-2603" in combined_raw
    assert "5105-1051-5815-2603" not in combined_sup
    assert "5105-XXXX-XXXX-2603" in combined_sup
    assert "09000075314" not in combined_sup
    assert "99999-78423" not in combined_sup
    assert "dsopk0000g" not in combined_sup
    assert "54711815567381" not in combined_sup
    assert "[REDACTED_CARD]" in combined_ana
    assert "[REDACTED_PAN]" in combined_ana
    assert "[REDACTED_PHONE]" in combined_ana
    assert "[REDACTED_ACCOUNT]" in combined_ana

    # NULL preservation on nullable notes column
    null_sql = "SELECT ticket_id, notes FROM support_tickets WHERE notes IS NULL LIMIT 3"
    null_g = validate_and_rewrite_sql(null_sql, policy, dialect="sqlite")
    with SQLiteAdapter(DB_PATH, read_only=True) as adapter:
        _, null_raw = adapter.execute_select(null_g.rewritten_sql)
    assert len(null_raw) > 0
    null_ana = mask_rows(null_raw, null_g.column_policies, role="Analyst")
    assert all(r["notes"] is None for r in null_ana)


def test_fastapi_endpoints(tmp_path: Path) -> None:
    policy_path = tmp_path / "api_policy.json"
    audit_path = tmp_path / "api_audit.jsonl"
    app = create_app(
        default_policy_path=str(policy_path),
        default_audit_path=str(audit_path),
        users_csv_path="data/users.csv",
    )
    client = TestClient(app)

    assert client.get("/health").status_code == 200
    users_resp = client.get("/users")
    assert users_resp.status_code == 200
    assert len(users_resp.json()["users"]) == 9

    scan_resp = client.post("/scan", json={"db_target": DB_PATH, "output_path": str(policy_path)})
    assert scan_resp.status_code == 200
    assert scan_resp.json()["summary"]["table_count"] == 9

    # Query as Support user from data/users.csv
    q_resp = client.post(
        "/query",
        json={
            "sql": "SELECT CARD_NO, NAME_ON_CARD FROM cards LIMIT 2",
            "username": "support_ravi",
            "role": "Support",
            "db_target": DB_PATH,
            "policy_path": str(policy_path),
        },
    )
    assert q_resp.status_code == 200
    body = q_resp.json()
    assert body["role"] == "Support"
    assert "-XXXX-XXXX-" in body["rows"][0]["CARD_NO"]

    # Blocked DML via API
    blk_resp = client.post(
        "/query",
        json={
            "sql": "DELETE FROM customers",
            "role": "Admin",
            "db_target": DB_PATH,
            "policy_path": str(policy_path),
        },
    )
    assert blk_resp.status_code == 403

    audit_resp = client.get("/audit")
    assert audit_resp.status_code == 200
    assert audit_resp.json()["count"] == 2
