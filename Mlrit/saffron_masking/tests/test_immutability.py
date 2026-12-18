"""Immutability and audit verification tests ensuring DB tables are never altered."""

from __future__ import annotations

import hashlib
from pathlib import Path

from fastapi.testclient import TestClient

from saffron_masking.api.server import create_app

DB_PATH = Path("sql/sqlite/saffron_bank.db")


def _file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def test_database_remains_byte_for_byte_immutable(tmp_path: Path) -> None:
    before_hash = _file_sha256(DB_PATH)

    policy_path = tmp_path / "policy.json"
    audit_path = tmp_path / "audit_log.jsonl"
    app = create_app(
        default_policy_path=str(policy_path),
        default_audit_path=str(audit_path),
        users_csv_path="data/users.csv",
    )
    client = TestClient(app)

    client.post("/scan", json={"db_target": str(DB_PATH), "output_path": str(policy_path)})

    for role in ("Admin", "Support", "Analyst"):
        r = client.post(
            "/query",
            json={
                "sql": "SELECT * FROM customers LIMIT 5",
                "role": role,
                "db_target": str(DB_PATH),
                "policy_path": str(policy_path),
            },
        )
        assert r.status_code == 200

    # Attempt disallowed mutations
    for bad in (
        "UPDATE customers SET cust_nm = 'HACKED'",
        "DELETE FROM accounts",
        "DROP TABLE cards",
    ):
        r = client.post(
            "/query",
            json={
                "sql": bad,
                "role": "Admin",
                "db_target": str(DB_PATH),
                "policy_path": str(policy_path),
            },
        )
        assert r.status_code == 403

    after_hash = _file_sha256(DB_PATH)
    assert before_hash == after_hash
    assert audit_path.exists()
    log_lines = audit_path.read_text(encoding="utf-8").strip().splitlines()
    assert len(log_lines) == 6
