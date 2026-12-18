"""Interactive Streamlit Dashboard for Saffron Bank: Auth, Customer Onboarding & Smart PII Masking."""

from __future__ import annotations

import csv
import sys
import time
from datetime import date
from pathlib import Path
from typing import Any, Dict, List

import pandas as pd
import streamlit as st

_PROJECT_ROOT = str(Path(__file__).resolve().parents[2])
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

from saffron_masking.config.default_rules import ROLES
from saffron_masking.engine.adapters import create_adapter, default_db_target
from saffron_masking.engine.audit import AuditLogger
from saffron_masking.engine.auth import AUTH_ROLES, DEFAULT_DEMO_PASSWORD, AuthStore, AuthUser
from saffron_masking.engine.masker import mask_rows
from saffron_masking.engine.onboarding import (
    ACCOUNT_TYPES,
    CARD_NETWORKS,
    KYC_MODES,
    OVD_TYPES,
    RESIDENCY_STATUSES,
    RISK_CATEGORIES,
    SEGMENTS,
    TAX_FORMS,
    AccountCreationInput,
    create_customer_account,
    get_customer_portfolio,
    list_branches,
)
from saffron_masking.engine.sql_guard import SQLGuardError, validate_and_rewrite_sql
from saffron_masking.scanner.detector import load_policy, scan_and_build_policy

POLICY_PATH = Path("policy.json")
AUDIT_PATH = Path("audit_log.jsonl")
USERS_CSV = Path("data/users.csv")
AUTH_CSV = Path("data/auth_users.csv")
CSV_DIR = Path("data/csv")

PRESET_QUERIES = {
    "Customers PII & Contacts": "SELECT customer_id, cust_nm, pita_nm, dob_dt, mob_no, alt_mob, emailid, pincode FROM customers LIMIT 10",
    "Cards (Uppercase Identifiers + Luhn)": "SELECT CARD_REF, CUSTOMER_ID, CARD_NO, NAME_ON_CARD, CREDIT_LIMIT, OUTSTANDING_AMT FROM cards LIMIT 10",
    "KYC Records (PAN, Aadhaar, JSON kyc_meta)": "SELECT kyc_id, customer_id, pan_no, aadhaar_no, kyc_status, kyc_meta FROM kyc_records LIMIT 10",
    "NRI International Customers (SSN & US Phone)": "SELECT customer_id, ssn, us_addr, us_city, us_state, us_zip, us_phone, residency_status FROM international_customers LIMIT 10",
    "Joined Customer + Account + Card View": (
        "SELECT c.customer_id, c.cust_nm, a.account_no, a.curr_bal, cd.CARD_NO, cd.OUTSTANDING_AMT "
        "FROM customers c "
        "JOIN accounts a ON c.customer_id = a.customer_id "
        "JOIN cards cd ON a.account_no = cd.LINKED_ACCT LIMIT 10"
    ),
    "Support Tickets & Hinglish Free-Text": "SELECT ticket_id, customer_id, category, ticket_text, notes FROM support_tickets LIMIT 10",
    "Transactions & Embedded Narration": "SELECT txn_id, account_no, amount_inr, dr_cr, rrn, bal_after, narration FROM transactions LIMIT 10",
    "Loan Applications (col_7 & Financial)": "SELECT app_id, customer_id, loan_type, amt_requested_inr, declared_income_inr, employer_nm, credit_score, col_7, remarks FROM loan_applications LIMIT 10",
    "Blocked Mutation Test (UPDATE)": "UPDATE customers SET mob_no = '0000000000' WHERE customer_id = 'CIF-007IS5OP'",
}


def _load_users() -> List[Dict[str, str]]:
    if not USERS_CSV.exists():
        return []
    with USERS_CSV.open("r", encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def _render_auth_gate(auth_store: AuthStore) -> None:
    st.title("🛡️ Saffron Bank Ltd — Portal Login & Registration")
    st.caption(
        "Sign in as a **Customer**, **Support** agent, **Admin**, or **Analyst**, "
        "or register a new account to get started."
    )

    tab_login, tab_register = st.tabs(["🔐 Login", "📝 Register New Account"])

    with tab_login:
        with st.form("login_form"):
            username = st.text_input("Username", placeholder="e.g. admin_anita, support_ravi, or your username")
            password = st.text_input("Password", type="password", placeholder="Enter password")
            submitted = st.form_submit_button("Sign In", type="primary", width="stretch")

        if submitted:
            try:
                user = auth_store.authenticate(username, password)
                st.session_state["auth_user"] = user
                st.success(f"Welcome, {user.display_name} ({user.role})!")
                st.rerun()
            except ValueError as exc:
                st.error(str(exc))

        with st.expander("Demo Staff Credentials (from data/users.csv)"):
            st.markdown(
                f"- **Admin:** `admin_anita` / `{DEFAULT_DEMO_PASSWORD}`\n"
                f"- **Support:** `support_ravi` / `{DEFAULT_DEMO_PASSWORD}`\n"
                f"- **Analyst:** `analyst_kavya` / `{DEFAULT_DEMO_PASSWORD}`\n"
                "- **Customer:** Register a new `Customer` account in the **Register New Account** tab."
            )

    with tab_register:
        with st.form("register_form"):
            reg_role = st.selectbox("Account Role", ["Customer", "Support", "Admin", "Analyst"], index=0)
            c1, c2 = st.columns(2)
            reg_username = c1.text_input("Username", placeholder="e.g. rahul.sharma")
            reg_display = c2.text_input("Full Name", placeholder="e.g. Rahul Sharma")
            c3, c4 = st.columns(2)
            reg_email = c3.text_input("Email Address", placeholder="e.g. rahul.sharma@saffronbank.example")
            reg_password = c4.text_input("Password (min 6 chars)", type="password")
            reg_cust_id = st.text_input(
                "Existing Customer ID (Optional, e.g. CIF-007IS5OP)",
                placeholder="Leave blank if creating a brand-new bank account",
            )
            reg_submitted = st.form_submit_button("Create Account & Sign In", type="primary", width="stretch")

        if reg_submitted:
            try:
                user = auth_store.register_user(
                    username=reg_username,
                    display_name=reg_display,
                    role=reg_role,
                    email=reg_email,
                    password=reg_password,
                    customer_id=reg_cust_id,
                )
                st.session_state["auth_user"] = user
                st.success(f"Registered `{user.username}` as `{user.role}`!")
                st.rerun()
            except ValueError as exc:
                st.error(str(exc))


def _render_customer_dashboard(
    user: AuthUser,
    auth_store: AuthStore,
    db_target: str,
    audit_logger: AuditLogger,
) -> None:
    st.title("🏦 Saffron Bank — Customer Onboarding & Account Portal")
    st.caption(
        f"Signed in as **{user.display_name}** (`{user.username}`)"
        + (f" | Linked Customer ID: `{user.customer_id}`" if user.customer_id else " | No bank account linked yet")
    )

    tab_open, tab_portfolio = st.tabs(["➕ Open New Bank Account", "💳 My Profile, Accounts & KYC"])

    try:
        branches = list_branches(db_target)
    except Exception as exc:
        st.error(f"Could not load branches from `{db_target}`: {exc}")
        return

    branch_labels = [
        f"{b['branch_nm']} ({b['city']}, {b['state']}) — {b['branch_code']} / {b['ifsc']}"
        for b in branches
    ]
    branch_codes = [b["branch_code"] for b in branches]

    with tab_open:
        st.markdown(
            "Complete all required customer, KYC, and account fields below. "
            "Submitting saves your linked records to both **CSV files** (`data/csv/*.csv`) and the **SQL database**."
        )
        with st.form("open_account_form"):
            st.subheader("1. Personal & Contact Details (customers.csv)")
            c1, c2, c3 = st.columns(3)
            cust_nm = c1.text_input("Full Name *", value=user.display_name)
            gender = c2.selectbox("Gender", ["", "M", "F", "O"])
            dob_val = c3.date_input(
                "Date of Birth *",
                value=date(1995, 1, 15),
                min_value=date(1920, 1, 1),
                max_value=date.today(),
            )

            c4, c5, c6 = st.columns(3)
            mob_no = c4.text_input("Mobile Number *", placeholder="+91-9000012345")
            alt_mob = c5.text_input("Alternate Mobile", placeholder="9999912345")
            emailid = c6.text_input("Email ID", value=user.email)

            c7, c8, c9 = st.columns(3)
            pita_nm = c7.text_input("Father's Name (pita_nm)", placeholder="Suresh Sharma")
            occupation = c8.text_input("Occupation", placeholder="Salaried - Private")
            preferred_lang = c9.text_input("Preferred Language", value="English")

            c10, c11 = st.columns(2)
            addr_line1 = c10.text_input("Address Line 1 *", placeholder="Flat 402, Lotus Residency")
            addr_line2 = c11.text_input("Address Line 2", placeholder="Andheri West")

            c12, c13, c14 = st.columns(3)
            city = c12.text_input("City *", placeholder="Mumbai")
            state = c13.text_input("State *", placeholder="Maharashtra")
            pincode = c14.text_input("Pincode (6 digits) *", placeholder="400053", max_chars=6)

            c15, c16 = st.columns(2)
            segment = c15.selectbox("Customer Segment *", list(SEGMENTS), index=1)
            risk_cat = c16.selectbox("Risk Category", list(RISK_CATEGORIES), index=0)

            st.subheader("2. KYC Verification Details (kyc_records.csv)")
            k1, k2, k3, k4 = st.columns(4)
            pan_no = k1.text_input("PAN Number", placeholder="ABCDE0000F", max_chars=10)
            aadhaar_no = k2.text_input("Aadhaar (12 digits)", placeholder="2345 6789 0123", max_chars=14)
            ovd_type = k3.selectbox("OVD Type", list(OVD_TYPES), index=0)
            kyc_mode = k4.selectbox("KYC Mode *", list(KYC_MODES), index=0)

            st.subheader("3. Branch & Bank Account Details (accounts.csv & cards.csv)")
            a1, a2, a3 = st.columns(3)
            branch_idx = a1.selectbox(
                "Home Branch *",
                range(len(branches)),
                format_func=lambda i: branch_labels[i],
            )
            acct_type = a2.selectbox("Account Type *", list(ACCOUNT_TYPES), index=0)
            curr_bal = a3.number_input("Initial Deposit (INR) *", min_value=0.0, value=5000.0, step=500.0)

            a4, a5, a6 = st.columns(3)
            nominee_nm = a4.text_input("Nominee Name", placeholder="Meera Sharma")
            nominee_rel = a5.text_input("Nominee Relationship", placeholder="Spouse")
            od_limit = a6.number_input("Overdraft Limit (INR)", min_value=0.0, value=0.0, step=1000.0)

            extra_info = st.text_input("Additional Account Notes", placeholder="Optional account remarks")

            d1, d2 = st.columns(2)
            issue_debit_card = d1.checkbox("Issue Linked Debit Card (cards.csv)", value=True)
            card_network = d2.selectbox("Card Network", list(CARD_NETWORKS), index=0)

            st.subheader("4. NRI / US Resident Details (international_customers.csv)")
            is_nri = st.checkbox(
                "Customer is a US Resident / NRI (required if Segment is NRI or Account Type is NRE/NRO)",
                value=False,
            )
            n1, n2, n3 = st.columns(3)
            ssn = n1.text_input("US SSN", placeholder="935-22-8793")
            us_phone = n2.text_input("US Phone", placeholder="+1 (510) 555-0165")
            residency_status = n3.selectbox("Residency Status", list(RESIDENCY_STATUSES), index=0)

            n4, n5, n6, n7 = st.columns(4)
            us_addr = n4.text_input("US Address", placeholder="9648 Birch Road Apt 10B")
            us_city = n5.text_input("US City", placeholder="Fremont")
            us_state = n6.text_input("US State (2-letter)", placeholder="CA", max_chars=2)
            us_zip = n7.text_input("US ZIP", placeholder="94536", max_chars=10)

            n8, n9, n10 = st.columns(3)
            fatca_flag = n8.selectbox("FATCA Flag", ["Y", "N"], index=0)
            tax_form = n9.selectbox("Tax Form", list(TAX_FORMS), index=0)
            tin_country = n10.text_input("TIN Country", value="US", max_chars=2)

            submit_acct = st.form_submit_button("🏦 Create Bank Account (Save to DB & CSVs)", type="primary", width="stretch")

        if submit_acct:
            started = time.perf_counter()
            try:
                req = AccountCreationInput(
                    cust_nm=cust_nm,
                    dob_dt=dob_val.isoformat(),
                    mob_no=mob_no,
                    addr_line1=addr_line1,
                    city=city,
                    state=state,
                    pincode=pincode,
                    home_branch=branch_codes[branch_idx],
                    segment=segment,
                    risk_cat=risk_cat,
                    gender=gender,
                    emailid=emailid,
                    addr_line2=addr_line2,
                    pita_nm=pita_nm,
                    alt_mob=alt_mob,
                    occupation=occupation,
                    preferred_lang=preferred_lang,
                    existing_customer_id=user.customer_id,
                    pan_no=pan_no,
                    aadhaar_no=aadhaar_no,
                    ovd_type=ovd_type,
                    kyc_mode=kyc_mode,
                    is_nri=is_nri,
                    ssn=ssn,
                    us_addr=us_addr,
                    us_city=us_city,
                    us_state=us_state,
                    us_zip=us_zip,
                    us_phone=us_phone,
                    residency_status=residency_status,
                    fatca_flag=fatca_flag,
                    tax_form=tax_form,
                    tin_country=tin_country,
                    acct_type=acct_type,
                    curr_bal=float(curr_bal),
                    nominee_nm=nominee_nm,
                    nominee_rel=nominee_rel,
                    od_limit_inr=float(od_limit) if od_limit > 0 else None,
                    extra_info=extra_info,
                    issue_debit_card=issue_debit_card,
                    card_network=card_network,
                )
                result = create_customer_account(req, db_target=db_target, csv_dir=CSV_DIR)
                updated = auth_store.link_customer_id(user.username, result["customer_id"])
                st.session_state["auth_user"] = updated

                elapsed = (time.perf_counter() - started) * 1000
                audit_logger.log_event(
                    username=user.username,
                    role="Customer",
                    dialect="sqlite",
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

                st.success(
                    f"Bank account created and saved to DB & CSVs! "
                    f"**Customer ID:** `{result['customer_id']}` | "
                    f"**Account No:** `{result['account_no']}` | "
                    f"**IFSC:** `{result['ifsc']}` | "
                    f"**KYC ID:** `{result['kyc_id']}`"
                    + (f" | **Debit Card:** `{result['card_no']}`" if result["card_no"] else "")
                )
            except Exception as exc:
                st.error(f"Could not create account: {exc}")

    with tab_portfolio:
        active_user: AuthUser = st.session_state["auth_user"]
        if not active_user.customer_id:
            st.info("You don't have a linked bank account yet. Use **Open New Bank Account** to create one.")
        else:
            portfolio = get_customer_portfolio(db_target, active_user.customer_id)
            if portfolio["customer"]:
                st.subheader("Customer Profile")
                st.dataframe(pd.DataFrame([portfolio["customer"]]), width="stretch")
            if portfolio["accounts"]:
                st.subheader("Bank Accounts")
                st.dataframe(pd.DataFrame(portfolio["accounts"]), width="stretch")
            if portfolio["kyc"]:
                st.subheader("KYC Records")
                st.dataframe(pd.DataFrame(portfolio["kyc"]), width="stretch")
            if portfolio["cards"]:
                st.subheader("Linked Cards")
                st.dataframe(pd.DataFrame(portfolio["cards"]), width="stretch")
            if portfolio["international"]:
                st.subheader("International / NRI Profile")
                st.dataframe(pd.DataFrame([portfolio["international"]]), width="stretch")


def _render_staff_dashboard(
    user: AuthUser,
    db_target: str,
    active_role: str,
    audit_logger: AuditLogger,
) -> None:
    st.title("🛡️ Saffron Bank Ltd — Smart Data Masking System")
    st.caption(
        "Automated PII Discovery, AST SQL Guard (`sqlglot`), and Role-Based Dynamic Masking "
        "without mutating underlying tables."
    )

    if not POLICY_PATH.exists():
        try:
            with create_adapter(db_target, read_only=True) as adapter:
                scan_and_build_policy(adapter, output_path=POLICY_PATH)
        except Exception as exc:
            st.error(f"Could not initialize policy from `{db_target}`: {exc}")
            return

    policy = load_policy(POLICY_PATH)
    summary = policy.get("summary", {})

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Dialect", policy.get("dialect", "sqlite").upper())
    m2.metric("Tables Profiled", summary.get("table_count", 0))
    m3.metric("PII / Sensitive Columns", summary.get("pii_columns_detected", 0))
    m4.metric("Active Role", active_role)

    tab_query, tab_catalog, tab_audit = st.tabs(
        ["🔎 Dynamic Query Playground", "🏷️ PII Classification Catalog", "📜 Audit Trail"]
    )

    with tab_query:
        preset_name = st.selectbox("Sample Queries", list(PRESET_QUERIES.keys()))
        sql_text = st.text_area("SQL Query (SELECT-only enforced)", value=PRESET_QUERIES[preset_name], height=110)

        if st.button("▶️ Execute Masked Query", type="primary"):
            started = time.perf_counter()
            dialect = policy.get("dialect", "sqlite")
            try:
                guarded = validate_and_rewrite_sql(sql_text, policy, dialect=dialect)
                with create_adapter(db_target, read_only=True) as adapter:
                    cols, raw_rows = adapter.execute_select(guarded.rewritten_sql)
                masked_rows = mask_rows(raw_rows, guarded.column_policies, role=active_role)
                masked_cols = [
                    c for c in cols
                    if active_role != "Admin"
                    and guarded.column_policies.get(c, {}).get("strategies", {}).get(active_role, "raw") != "raw"
                    and guarded.column_policies.get(c, {}).get("pii_type") is not None
                ]
                elapsed = (time.perf_counter() - started) * 1000
                audit_logger.log_event(
                    username=user.username,
                    role=active_role,
                    dialect=dialect,
                    raw_sql=sql_text,
                    rewritten_sql=guarded.rewritten_sql,
                    tables_accessed=guarded.tables_accessed,
                    masked_columns=masked_cols,
                    row_count=len(masked_rows),
                    status="ALLOWED",
                    execution_ms=elapsed,
                )

                st.info(
                    f"**Role:** `{active_role}` | **Masked Columns:** {', '.join(masked_cols) or 'None (Full View)'} | "
                    f"**Rows:** {len(masked_rows)} | **Latency:** {elapsed:.1f} ms"
                )
                with st.expander("AST Rewritten SQL & Column Lineage"):
                    st.code(guarded.rewritten_sql, language="sql")
                df = pd.DataFrame(masked_rows)
                st.dataframe(df, width="stretch")
            except SQLGuardError as exc:
                elapsed = (time.perf_counter() - started) * 1000
                audit_logger.log_event(
                    username=user.username,
                    role=active_role,
                    dialect=dialect,
                    raw_sql=sql_text,
                    rewritten_sql=None,
                    tables_accessed=[],
                    masked_columns=[],
                    row_count=0,
                    status="BLOCKED",
                    reason=str(exc),
                    execution_ms=elapsed,
                )
                st.error(f"🛑 Blocked by SQL Guard: {exc}")
            except Exception as exc:
                st.error(f"Execution error: {exc}")

    with tab_catalog:
        rows_meta: List[Dict[str, Any]] = []
        for tname, tinfo in policy.get("tables", {}).items():
            for cname, cinfo in tinfo.get("columns", {}).items():
                rows_meta.append(
                    {
                        "Table": tname,
                        "Column": cname,
                        "Type": cinfo.get("data_type"),
                        "Sensitivity Tag": cinfo.get("sensitivity_tag"),
                        "PII Type": cinfo.get("pii_type") or "-",
                        "Confidence": cinfo.get("confidence"),
                        "Admin": cinfo["strategies"].get("Admin"),
                        "Support": cinfo["strategies"].get("Support"),
                        "Analyst": cinfo["strategies"].get("Analyst"),
                        "Signals": ", ".join(cinfo.get("detection_sources", [])),
                        "Embedded PII": ", ".join(cinfo.get("embedded_pii_types", [])),
                        "Note": cinfo.get("inspection_note") or "",
                    }
                )
        cat_df = pd.DataFrame(rows_meta)
        selected_table = st.multiselect(
            "Filter by Table",
            options=sorted(cat_df["Table"].unique().tolist()),
            default=[],
        )
        if selected_table:
            cat_df = cat_df[cat_df["Table"].isin(selected_table)]
        st.dataframe(cat_df, width="stretch", height=520)

    with tab_audit:
        entries = audit_logger.read_logs(limit=100)
        if entries:
            st.dataframe(pd.DataFrame(entries), width="stretch")
        else:
            st.info("No audit log events recorded yet.")


def main() -> None:
    st.set_page_config(
        page_title="Saffron Bank — Smart PII Masking & Banking Portal",
        page_icon="🛡️",
        layout="wide",
    )

    auth_store = AuthStore(auth_csv_path=AUTH_CSV, staff_csv_path=USERS_CSV)
    audit_logger = AuditLogger(AUDIT_PATH)

    if "auth_user" not in st.session_state or st.session_state["auth_user"] is None:
        _render_auth_gate(auth_store)
        return

    user: AuthUser = st.session_state["auth_user"]

    with st.sidebar:
        st.header("Connection & Access Context")
        db_target = st.text_input("Database Target (Path or DSN)", value=default_db_target())
        st.markdown(f"**Signed In:** {user.display_name} (`{user.username}`)")
        st.markdown(f"**Role:** `{user.role}`")

        active_role = user.role
        if user.role == "Admin":
            active_role = st.selectbox(
                "Role Preview (Admin Only)",
                ROLES,
                index=ROLES.index("Admin"),
            )

        if user.role in ROLES:
            st.divider()
            if st.button("🔍 Scan Database & Refresh Policy", width="stretch"):
                try:
                    with create_adapter(db_target, read_only=True) as adapter:
                        scan_and_build_policy(adapter, output_path=POLICY_PATH)
                    st.success("PII scan completed and policy.json updated.")
                except Exception as exc:
                    st.error(f"Scan failed: {exc}")

        st.divider()
        if st.button("🚪 Sign Out", width="stretch"):
            st.session_state["auth_user"] = None
            st.rerun()

    if user.role == "Customer":
        _render_customer_dashboard(user, auth_store, db_target, audit_logger)
    else:
        _render_staff_dashboard(user, db_target, active_role, audit_logger)


if __name__ == "__main__":
    main()
