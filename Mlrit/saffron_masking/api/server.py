"""FastAPI REST API for Saffron Bank Smart Data Masking System."""

from __future__ import annotations

import csv
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException, Query
from pydantic import BaseModel, Field

_PROJECT_ROOT = str(Path(__file__).resolve().parents[2])
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

from saffron_masking.config.default_rules import ROLES
from saffron_masking.engine.adapters import create_adapter, default_db_target
from saffron_masking.engine.audit import AuditLogger
from saffron_masking.engine.auth import AuthStore
from saffron_masking.engine.masker import mask_rows, normalize_role
from saffron_masking.engine.onboarding import (
    AccountCreationInput,
    create_customer_account,
    get_customer_portfolio,
    list_branches,
)
from saffron_masking.engine.sql_guard import SQLGuardError, validate_and_rewrite_sql
from saffron_masking.scanner.detector import load_policy, scan_and_build_policy


class ScanRequest(BaseModel):
    db_target: Optional[str] = Field(
        default=None,
        description="SQLite path or postgresql:///mysql:// DSN. Defaults to SAFFRON_DB_URL or sql/sqlite/saffron_bank.db.",
    )
    sample_size: int = Field(default=120, ge=10, le=2000)
    output_path: str = Field(default="policy.json")


class QueryRequest(BaseModel):
    sql: str = Field(..., description="Read-only SELECT query to execute.")
    role: str = Field(default="Analyst", description="User role: Admin, Support, or Analyst.")
    username: Optional[str] = Field(
        default=None,
        description="Optional username from data/users.csv; if provided, role can be resolved or validated.",
    )
    db_target: Optional[str] = Field(default=None)
    policy_path: str = Field(default="policy.json")
    limit: Optional[int] = Field(default=100, ge=1, le=5000)


class PolicyOverrideRequest(BaseModel):
    table: str
    column: str
    strategies: Dict[str, str]


class RegisterRequest(BaseModel):
    username: str
    display_name: str
    role: str = Field(default="Customer", description="Customer, Support, Admin, or Analyst")
    email: str
    password: str
    customer_id: str = ""


class LoginRequest(BaseModel):
    username: str
    password: str


class AccountCreateRequest(BaseModel):
    username: Optional[str] = None
    cust_nm: str
    dob_dt: str
    mob_no: str
    addr_line1: str
    city: str
    state: str
    pincode: str
    home_branch: str
    segment: str = "Retail"
    risk_cat: str = "LOW"
    gender: str = ""
    emailid: str = ""
    addr_line2: str = ""
    pita_nm: str = ""
    alt_mob: str = ""
    occupation: str = ""
    preferred_lang: str = "English"
    existing_customer_id: str = ""
    pan_no: str = ""
    aadhaar_no: str = ""
    ovd_type: str = "Aadhaar"
    kyc_mode: str = "In-Person"
    is_nri: bool = False
    ssn: str = ""
    us_addr: str = ""
    us_city: str = ""
    us_state: str = ""
    us_zip: str = ""
    us_phone: str = ""
    residency_status: str = "H-1B"
    fatca_flag: str = "Y"
    tax_form: str = "W-9"
    tin_country: str = "US"
    acct_type: str = "SAVINGS"
    curr_bal: float = 0.0
    nominee_nm: str = ""
    nominee_rel: str = ""
    od_limit_inr: Optional[float] = None
    extra_info: str = ""
    issue_debit_card: bool = True
    card_network: str = "VISA"
    db_target: Optional[str] = None


def load_demo_users(users_csv: str | Path = "data/users.csv") -> List[Dict[str, str]]:
    path = Path(users_csv)
    if not path.exists():
        return []
    with path.open("r", encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def create_app(
    default_policy_path: str = "policy.json",
    default_audit_path: str = "audit_log.jsonl",
    users_csv_path: str = "data/users.csv",
    auth_csv_path: str = "data/auth_users.csv",
    csv_dir: str = "data/csv",
) -> FastAPI:
    app = FastAPI(
        title="Saffron Bank — Smart Data Masking API",
        description="Automated PII scanner, AST SQL guard, role-based dynamic data masking engine, and customer onboarding.",
        version="1.0.0",
    )

    audit_logger = AuditLogger(default_audit_path)
    auth_store = AuthStore(auth_csv_path=auth_csv_path, staff_csv_path=users_csv_path)

    def _get_or_build_policy(db_target: str, policy_path: str) -> Dict[str, Any]:
        p = Path(policy_path)
        if p.exists():
            return load_policy(p)
        with create_adapter(db_target, read_only=True) as adapter:
            return scan_and_build_policy(adapter, output_path=p)

    @app.get("/health")
    def health() -> Dict[str, str]:
        return {"status": "ok", "service": "saffron-masking"}

    @app.get("/users")
    def get_users() -> Dict[str, Any]:
        users = load_demo_users(users_csv_path)
        return {"roles": list(ROLES), "users": users}

    @app.post("/scan")
    def run_scan(req: ScanRequest) -> Dict[str, Any]:
        target = req.db_target or default_db_target()
        try:
            with create_adapter(target, read_only=True) as adapter:
                policy = scan_and_build_policy(
                    adapter,
                    output_path=req.output_path,
                    sample_size=req.sample_size,
                )
            return {
                "status": "scanned",
                "policy_path": req.output_path,
                "summary": policy["summary"],
                "dialect": policy["dialect"],
            }
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    @app.get("/policy")
    def get_policy(
        policy_path: str = Query(default=default_policy_path),
        db_target: Optional[str] = Query(default=None),
    ) -> Dict[str, Any]:
        target = db_target or default_db_target()
        return _get_or_build_policy(target, policy_path)

    @app.post("/policy/override")
    def override_policy(
        req: PolicyOverrideRequest,
        policy_path: str = Query(default=default_policy_path),
    ) -> Dict[str, Any]:
        p = Path(policy_path)
        if not p.exists():
            raise HTTPException(status_code=404, detail="Policy not found. Run POST /scan first.")
        policy = load_policy(p)
        table_entry = policy.get("tables", {}).get(req.table)
        if not table_entry or req.column not in table_entry.get("columns", {}):
            raise HTTPException(
                status_code=404,
                detail=f"Column {req.table}.{req.column} not found in policy.",
            )
        col_entry = table_entry["columns"][req.column]
        col_entry["strategies"].update(req.strategies)
        import json

        p.write_text(json.dumps(policy, indent=2, ensure_ascii=False), encoding="utf-8")
        return {"status": "updated", "column": col_entry}

    @app.post("/query")
    def execute_masked_query(req: QueryRequest) -> Dict[str, Any]:
        started = time.perf_counter()
        target = req.db_target or default_db_target()
        policy_file = req.policy_path or default_policy_path

        # Resolve user role if username matches data/users.csv
        users = {u["username"]: u for u in load_demo_users(users_csv_path)}
        resolved_username = req.username or f"anon_{req.role.lower()}"
        effective_role = req.role
        if req.username and req.username in users:
            effective_role = users[req.username]["role"]

        try:
            norm_role = normalize_role(effective_role)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        policy = _get_or_build_policy(target, policy_file)
        dialect = policy.get("dialect", "sqlite")

        try:
            guarded = validate_and_rewrite_sql(req.sql, policy, dialect=dialect)
        except SQLGuardError as exc:
            elapsed = (time.perf_counter() - started) * 1000
            audit_logger.log_event(
                username=resolved_username,
                role=norm_role,
                dialect=dialect,
                raw_sql=req.sql,
                rewritten_sql=None,
                tables_accessed=[],
                masked_columns=[],
                row_count=0,
                status="BLOCKED",
                reason=str(exc),
                execution_ms=elapsed,
            )
            raise HTTPException(status_code=403, detail=str(exc)) from exc

        try:
            with create_adapter(target, read_only=True) as adapter:
                columns, raw_rows = adapter.execute_select(guarded.rewritten_sql)
        except Exception as exc:
            elapsed = (time.perf_counter() - started) * 1000
            audit_logger.log_event(
                username=resolved_username,
                role=norm_role,
                dialect=dialect,
                raw_sql=req.sql,
                rewritten_sql=guarded.rewritten_sql,
                tables_accessed=guarded.tables_accessed,
                masked_columns=[],
                row_count=0,
                status="ERROR",
                reason=str(exc),
                execution_ms=elapsed,
            )
            raise HTTPException(status_code=400, detail=f"Query execution error: {exc}") from exc

        if req.limit and len(raw_rows) > req.limit:
            raw_rows = raw_rows[: req.limit]

        masked = mask_rows(raw_rows, guarded.column_policies, role=norm_role)
        masked_cols = [
            col
            for col in columns
            if norm_role != "Admin"
            and guarded.column_policies.get(col, {}).get("strategies", {}).get(norm_role, "raw")
            != "raw"
            and guarded.column_policies.get(col, {}).get("pii_type") is not None
        ]

        elapsed = (time.perf_counter() - started) * 1000
        audit_logger.log_event(
            username=resolved_username,
            role=norm_role,
            dialect=dialect,
            raw_sql=req.sql,
            rewritten_sql=guarded.rewritten_sql,
            tables_accessed=guarded.tables_accessed,
            masked_columns=masked_cols,
            row_count=len(masked),
            status="ALLOWED",
            execution_ms=elapsed,
        )

        return {
            "username": resolved_username,
            "role": norm_role,
            "dialect": dialect,
            "tables_accessed": guarded.tables_accessed,
            "rewritten_sql": guarded.rewritten_sql,
            "columns": columns,
            "masked_columns": masked_cols,
            "row_count": len(masked),
            "rows": masked,
        }

    @app.get("/audit")
    def get_audit(limit: int = Query(default=100, ge=1, le=1000)) -> Dict[str, Any]:
        entries = audit_logger.read_logs(limit=limit)
        return {"count": len(entries), "entries": entries}

    @app.post("/auth/register")
    def register_user_endpoint(req: RegisterRequest) -> Dict[str, Any]:
        try:
            user = auth_store.register_user(
                username=req.username,
                display_name=req.display_name,
                role=req.role,
                email=req.email,
                password=req.password,
                customer_id=req.customer_id,
            )
            return {
                "status": "registered",
                "user": {
                    "username": user.username,
                    "display_name": user.display_name,
                    "role": user.role,
                    "email": user.email,
                    "customer_id": user.customer_id,
                },
            }
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/auth/login")
    def login_user_endpoint(req: LoginRequest) -> Dict[str, Any]:
        try:
            user = auth_store.authenticate(req.username, req.password)
            return {
                "status": "authenticated",
                "user": {
                    "username": user.username,
                    "display_name": user.display_name,
                    "role": user.role,
                    "email": user.email,
                    "customer_id": user.customer_id,
                },
            }
        except ValueError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc

    @app.get("/branches")
    def get_branches(db_target: Optional[str] = Query(default=None)) -> Dict[str, Any]:
        target = db_target or default_db_target()
        branches = list_branches(target)
        return {"count": len(branches), "branches": branches}

    @app.post("/customers/accounts")
    def create_account_endpoint(req: AccountCreateRequest) -> Dict[str, Any]:
        target = req.db_target or default_db_target()
        started = time.perf_counter()
        payload = req.model_dump(exclude={"username", "db_target"})
        try:
            result = create_customer_account(
                AccountCreationInput(**payload),
                db_target=target,
                csv_dir=csv_dir,
            )
            if req.username:
                try:
                    auth_store.link_customer_id(req.username, result["customer_id"])
                except ValueError:
                    pass
            elapsed = (time.perf_counter() - started) * 1000
            audit_logger.log_event(
                username=req.username or result["customer_id"],
                role="Customer",
                dialect="sqlite" if not target.startswith(("postgres", "mysql")) else target.split(":")[0],
                raw_sql="ONBOARDING_CREATE_ACCOUNT",
                rewritten_sql=None,
                tables_accessed=[
                    t
                    for t, present in (
                        ("customers", result["customer"] is not None),
                        ("kyc_records", True),
                        ("international_customers", result["is_nri"]),
                        ("accounts", True),
                        ("cards", result["card"] is not None),
                    )
                    if present
                ],
                masked_columns=[],
                row_count=1,
                status="ONBOARDED",
                execution_ms=elapsed,
            )
            return {"status": "created", **result}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    @app.get("/customers/{customer_id}/summary")
    def get_customer_summary(
        customer_id: str,
        db_target: Optional[str] = Query(default=None),
    ) -> Dict[str, Any]:
        target = db_target or default_db_target()
        return get_customer_portfolio(target, customer_id)

    return app


app = create_app()
