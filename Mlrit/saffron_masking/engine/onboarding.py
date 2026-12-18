"""Customer onboarding & bank account creation synced to both DB and CSV files."""

from __future__ import annotations

import csv
import json
import re
import secrets
import string
from dataclasses import asdict, dataclass
from datetime import date, datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from saffron_masking.engine.adapters import DatabaseAdapter, create_adapter

SEGMENTS = ("Salaried", "Retail", "Senior Citizen", "Self-Employed", "Premium", "Student", "NRI")
RISK_CATEGORIES = ("LOW", "MEDIUM", "HIGH")
OVD_TYPES = ("Aadhaar", "Passport", "Driving Licence", "Voter ID", "NREGA Job Card")
KYC_MODES = ("In-Person", "Aadhaar OTP", "CKYC Download", "DigiLocker", "Video KYC")
ACCOUNT_TYPES = ("SAVINGS", "SALARY", "CURRENT", "NRE", "NRO", "FD", "RD")
RESIDENCY_STATUSES = ("H-1B", "US Citizen", "Green Card Holder", "L-1", "F-1 Student")
TAX_FORMS = ("W-9", "W-8BEN")
CARD_NETWORKS = ("VISA", "MASTERCARD")

_DEFAULT_INTEREST_RATES = {
    "SAVINGS": 3.25,
    "SALARY": 3.50,
    "CURRENT": 0.00,
    "NRE": 4.00,
    "NRO": 4.00,
    "FD": 6.50,
    "RD": 6.25,
}

_ALNUM = string.ascii_uppercase + string.digits


def _gen_code(prefix: str, length: int = 8) -> str:
    return f"{prefix}-{''.join(secrets.choice(_ALNUM) for _ in range(length))}"


def _gen_account_no() -> str:
    first = str(secrets.randbelow(9) + 1)
    rest = "".join(str(secrets.randbelow(10)) for _ in range(13))
    return first + rest


def _make_luhn_test_card(network: str = "VISA") -> str:
    prefix8 = "41111111" if network.upper() == "VISA" else "55555555"
    body7 = "".join(str(secrets.randbelow(10)) for _ in range(7))
    prefix15 = prefix8 + body7
    digits = [int(c) for c in prefix15]
    total = 0
    for idx, d in enumerate(reversed(digits)):
        if idx % 2 == 0:
            doubled = d * 2
            total += doubled - 9 if doubled > 9 else doubled
        else:
            total += d
    check = (10 - (total % 10)) % 10
    return prefix15 + str(check)


@dataclass
class AccountCreationInput:
    # Customer fields (customers.csv)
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

    # KYC fields (kyc_records.csv)
    pan_no: str = ""
    aadhaar_no: str = ""
    ovd_type: str = "Aadhaar"
    kyc_mode: str = "In-Person"

    # International / NRI fields (international_customers.csv)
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

    # Account fields (accounts.csv)
    acct_type: str = "SAVINGS"
    curr_bal: float = 0.0
    nominee_nm: str = ""
    nominee_rel: str = ""
    od_limit_inr: Optional[float] = None
    extra_info: str = ""

    # Optional linked debit card (cards.csv)
    issue_debit_card: bool = True
    card_network: str = "VISA"


def list_branches(db_target: str) -> List[Dict[str, str]]:
    """Fetch available branches from the database."""
    with create_adapter(db_target, read_only=True) as adapter:
        _, rows = adapter.execute_select(
            "SELECT branch_code, ifsc, branch_nm, city, state "
            "FROM branches ORDER BY branch_nm;"
        )
    return [
        {
            "branch_code": str(r["branch_code"]),
            "ifsc": str(r["ifsc"]),
            "branch_nm": str(r["branch_nm"]),
            "city": str(r["city"]),
            "state": str(r["state"]),
        }
        for r in rows
    ]


def _format_csv_val(val: Any) -> str:
    if val is None:
        return ""
    if isinstance(val, float):
        return f"{val:.2f}"
    return str(val)


def _append_row_to_csv(csv_path: Path, row: Dict[str, Any]) -> None:
    """Append a row using the exact header order of an existing CSV file."""
    if not csv_path.exists():
        raise FileNotFoundError(f"Target CSV file not found: {csv_path}")

    with csv_path.open("r", encoding="utf-8", newline="") as fh:
        reader = csv.reader(fh)
        header = next(reader)

    # Check if file ends with newline before appending
    needs_leading_newline = False
    raw_bytes = csv_path.read_bytes()
    if raw_bytes and not raw_bytes.endswith(b"\n"):
        needs_leading_newline = True

    with csv_path.open("a", encoding="utf-8", newline="") as fh:
        if needs_leading_newline:
            fh.write("\n")
        writer = csv.DictWriter(fh, fieldnames=header, lineterminator="\n")
        writer.writerow({col: _format_csv_val(row.get(col)) for col in header})


def _insert_row_sql(
    adapter: DatabaseAdapter,
    table: str,
    row: Dict[str, Any],
) -> None:
    cols = list(row.keys())
    quoted_cols = ", ".join(adapter.quote_ident(c) for c in cols)
    ph = "?" if adapter.dialect == "sqlite" else "%s"
    placeholders = ", ".join(ph for _ in cols)
    qt = adapter.quote_ident(table)
    sql = f"INSERT INTO {qt} ({quoted_cols}) VALUES ({placeholders})"
    values = [row[c] for c in cols]

    if adapter.dialect == "sqlite":
        adapter.conn.execute(sql, values)
    else:
        with adapter.conn.cursor() as cur:
            cur.execute(sql, values)


def _validate_and_normalize(req: AccountCreationInput) -> Tuple[AccountCreationInput, bool]:
    if not req.cust_nm.strip():
        raise ValueError("Customer full name (`cust_nm`) is required.")
    if not re.match(r"^\d{4}-\d{2}-\d{2}$", req.dob_dt.strip()):
        raise ValueError("Date of birth (`dob_dt`) must be YYYY-MM-DD.")
    if not req.mob_no.strip() or len(re.sub(r"\D", "", req.mob_no)) < 10:
        raise ValueError("Valid mobile number (`mob_no`) with at least 10 digits is required.")
    if not req.addr_line1.strip() or not req.city.strip() or not req.state.strip():
        raise ValueError("Address line 1, city, and state are required.")
    if not re.match(r"^\d{6}$", req.pincode.strip()):
        raise ValueError("Pincode must be a 6-digit string.")
    if req.emailid.strip() and "@" not in req.emailid:
        raise ValueError("Invalid email address format.")
    if req.pan_no.strip():
        pan = req.pan_no.strip().upper()
        if not re.match(r"^[A-Z]{5}[0-9]{4}[A-Z]$", pan):
            raise ValueError("PAN must follow AAAAA9999A format (e.g. ABCDE0000F).")
        req.pan_no = pan
    if req.aadhaar_no.strip():
        digits = re.sub(r"[\s-]", "", req.aadhaar_no.strip())
        if not re.match(r"^\d{12}$", digits):
            raise ValueError("Aadhaar number must be 12 digits.")
        req.aadhaar_no = f"{digits[:4]} {digits[4:8]} {digits[8:]}"
    if req.curr_bal < 0:
        raise ValueError("Initial deposit balance (`curr_bal`) cannot be negative.")
    if req.acct_type not in ACCOUNT_TYPES:
        raise ValueError(f"Unsupported account type: {req.acct_type}")

    nri_needed = bool(
        req.is_nri or req.segment == "NRI" or req.acct_type in ("NRE", "NRO")
    )
    if nri_needed:
        if not req.ssn.strip() or not re.match(r"^\d{3}[\s-]?\d{2}[\s-]?\d{4}$", req.ssn.strip()):
            raise ValueError("Valid US SSN (`9xx-xx-xxxx`) is required for NRI/NRE/NRO accounts.")
        if not req.us_addr.strip() or not req.us_city.strip() or not req.us_state.strip() or not req.us_zip.strip():
            raise ValueError("US address, city, 2-letter state, and ZIP are required for NRI customers.")
        if len(req.us_state.strip()) != 2:
            raise ValueError("US state must be a 2-letter code (e.g. CA, NJ, TX).")
        req.us_state = req.us_state.strip().upper()

    return req, nri_needed


def create_customer_account(
    req: AccountCreationInput,
    db_target: str,
    csv_dir: str | Path = "data/csv",
) -> Dict[str, Any]:
    """Create linked customer, KYC, optional NRI, account, and optional card in DB and CSVs."""
    req, nri_needed = _validate_and_normalize(req)
    csv_root = Path(csv_dir)
    today_iso = date.today().isoformat()
    now_ts = datetime.now().strftime("%Y-%m-%dT%H:%M:%S")

    adapter = create_adapter(db_target, read_only=False)
    try:
        # Look up branch IFSC
        ph = "?" if adapter.dialect == "sqlite" else "%s"
        _, branch_rows = adapter.execute_select(
            f"SELECT branch_code, ifsc, branch_nm FROM branches WHERE branch_code = {ph}",
            (req.home_branch.strip(),),
        )
        if not branch_rows:
            raise ValueError(f"Unknown home branch code: '{req.home_branch}'.")
        branch_code = str(branch_rows[0]["branch_code"])
        ifsc = str(branch_rows[0]["ifsc"])

        creating_new_customer = True
        customer_id = req.existing_customer_id.strip()
        if customer_id:
            _, existing_cust = adapter.execute_select(
                f"SELECT customer_id FROM customers WHERE customer_id = {ph}",
                (customer_id,),
            )
            if existing_cust:
                creating_new_customer = False
        if not customer_id:
            customer_id = _gen_code("CIF", 8)

        kyc_id = _gen_code("KYC", 8)
        account_no = _gen_account_no()
        int_rate = _DEFAULT_INTEREST_RATES.get(req.acct_type, 3.25)

        customer_row: Optional[Dict[str, Any]] = None
        if creating_new_customer:
            customer_row = {
                "customer_id": customer_id,
                "cust_nm": req.cust_nm.strip(),
                "gender": req.gender.strip() or None,
                "dob_dt": req.dob_dt.strip(),
                "mob_no": req.mob_no.strip(),
                "emailid": req.emailid.strip() or None,
                "addr_line1": req.addr_line1.strip(),
                "addr_line2": req.addr_line2.strip() or None,
                "city": req.city.strip(),
                "state": req.state.strip(),
                "pincode": req.pincode.strip(),
                "pita_nm": req.pita_nm.strip() or None,
                "alt_mob": req.alt_mob.strip() or None,
                "occupation": req.occupation.strip() or None,
                "segment": req.segment.strip() or "Retail",
                "risk_cat": req.risk_cat.strip() or "LOW",
                "home_branch": branch_code,
                "customer_since": today_iso,
                "preferred_lang": req.preferred_lang.strip() or None,
                "last_login_ts": now_ts,
            }

        kyc_verified = req.kyc_mode in ("Aadhaar OTP", "DigiLocker", "Video KYC")
        kyc_meta_dict = {
            "src": req.kyc_mode.upper(),
            "ovd": req.ovd_type,
            "father_name": req.pita_nm.strip() or None,
            "channel": "SELF_ONBOARDING",
        }
        kyc_row = {
            "kyc_id": kyc_id,
            "customer_id": customer_id,
            "pan_no": req.pan_no.strip() or None,
            "aadhaar_no": req.aadhaar_no.strip() or None,
            "ovd_type": req.ovd_type.strip() or None,
            "kyc_status": "VERIFIED" if kyc_verified else "PENDING",
            "kyc_mode": req.kyc_mode.strip(),
            "verified_on": today_iso if kyc_verified else None,
            "verified_by": "SYSTEM_EKYC" if kyc_verified else None,
            "next_review_dt": f"{date.today().year + 5}-{date.today().month:02d}-{date.today().day:02d}",
            "kyc_meta": json.dumps({k: v for k, v in kyc_meta_dict.items() if v is not None}, ensure_ascii=False),
        }

        intl_row: Optional[Dict[str, Any]] = None
        if nri_needed:
            _, existing_intl = adapter.execute_select(
                f"SELECT customer_id FROM international_customers WHERE customer_id = {ph}",
                (customer_id,),
            )
            if not existing_intl:
                intl_row = {
                    "customer_id": customer_id,
                    "ssn": req.ssn.strip(),
                    "us_addr": req.us_addr.strip(),
                    "us_city": req.us_city.strip(),
                    "us_state": req.us_state.strip(),
                    "us_zip": req.us_zip.strip(),
                    "us_phone": req.us_phone.strip() or None,
                    "residency_status": req.residency_status.strip(),
                    "fatca_flag": req.fatca_flag.strip() or "Y",
                    "tax_form": req.tax_form.strip() or "W-9",
                    "tin_country": req.tin_country.strip() or "US",
                    "fatca_reported_on": today_iso if req.fatca_flag.strip() == "Y" else None,
                }

        account_row = {
            "account_no": account_no,
            "customer_id": customer_id,
            "branch_code": branch_code,
            "ifsc": ifsc,
            "acct_type": req.acct_type,
            "curr_bal": round(float(req.curr_bal), 2),
            "open_dt": today_iso,
            "acct_status": "ACTIVE",
            "nominee_nm": req.nominee_nm.strip() or None,
            "nominee_rel": req.nominee_rel.strip() or None,
            "od_limit_inr": round(float(req.od_limit_inr), 2) if req.od_limit_inr is not None else None,
            "int_rate_pct": int_rate,
            "extra_info": req.extra_info.strip() or None,
            "last_txn_dt": today_iso if float(req.curr_bal) > 0 else None,
        }

        card_row: Optional[Dict[str, Any]] = None
        if req.issue_debit_card:
            card_row = {
                "CARD_REF": _gen_code("CRD", 8),
                "CUSTOMER_ID": customer_id,
                "LINKED_ACCT": account_no,
                "CARD_NO": _make_luhn_test_card(req.card_network),
                "CARD_NETWORK": req.card_network.upper(),
                "CARD_TYPE": "DEBIT",
                "CARD_VARIANT": "Platinum",
                "NAME_ON_CARD": req.cust_nm.strip().upper()[:26],
                "EXP_MM": date.today().month,
                "EXP_YYYY": date.today().year + 5,
                "CREDIT_LIMIT": None,
                "OUTSTANDING_AMT": None,
                "CARD_STATUS": "ACTIVE",
                "ISSUED_ON": today_iso,
            }

        # 1. Insert atomically into DB
        if adapter.dialect == "sqlite" and not adapter.conn.in_transaction:
            adapter.conn.execute("BEGIN;")
        if customer_row is not None:
            _insert_row_sql(adapter, "customers", customer_row)
        _insert_row_sql(adapter, "kyc_records", kyc_row)
        if intl_row is not None:
            _insert_row_sql(adapter, "international_customers", intl_row)
        _insert_row_sql(adapter, "accounts", account_row)
        if card_row is not None:
            _insert_row_sql(adapter, "cards", card_row)
        adapter.conn.commit()

        # 2. Persist matching rows to CSV files
        if customer_row is not None:
            _append_row_to_csv(csv_root / "customers.csv", customer_row)
        _append_row_to_csv(csv_root / "kyc_records.csv", kyc_row)
        if intl_row is not None:
            _append_row_to_csv(csv_root / "international_customers.csv", intl_row)
        _append_row_to_csv(csv_root / "accounts.csv", account_row)
        if card_row is not None:
            _append_row_to_csv(csv_root / "cards.csv", card_row)

    except Exception:
        try:
            adapter.conn.rollback()
        except Exception:
            pass
        raise
    finally:
        adapter.close()

    return {
        "customer_id": customer_id,
        "account_no": account_no,
        "ifsc": ifsc,
        "branch_code": branch_code,
        "kyc_id": kyc_id,
        "card_ref": card_row["CARD_REF"] if card_row else None,
        "card_no": card_row["CARD_NO"] if card_row else None,
        "is_nri": intl_row is not None,
        "customer": customer_row,
        "kyc": kyc_row,
        "international": intl_row,
        "account": account_row,
        "card": card_row,
    }


def get_customer_portfolio(db_target: str, customer_id: str) -> Dict[str, Any]:
    """Fetch a customer's linked profile, KYC, international info, accounts, and cards."""
    cid = customer_id.strip()
    if not cid:
        return {"customer": None, "kyc": [], "international": None, "accounts": [], "cards": []}

    with create_adapter(db_target, read_only=True) as adapter:
        ph = "?" if adapter.dialect == "sqlite" else "%s"
        _, cust_rows = adapter.execute_select(
            f"SELECT * FROM customers WHERE customer_id = {ph}", (cid,)
        )
        _, kyc_rows = adapter.execute_select(
            f"SELECT * FROM kyc_records WHERE customer_id = {ph}", (cid,)
        )
        _, intl_rows = adapter.execute_select(
            f"SELECT * FROM international_customers WHERE customer_id = {ph}", (cid,)
        )
        _, acct_rows = adapter.execute_select(
            f"SELECT * FROM accounts WHERE customer_id = {ph} ORDER BY open_dt DESC", (cid,)
        )
        q_cid = adapter.quote_ident("CUSTOMER_ID")
        _, card_rows = adapter.execute_select(
            f"SELECT * FROM cards WHERE {q_cid} = {ph}", (cid,)
        )

    return {
        "customer": cust_rows[0] if cust_rows else None,
        "kyc": kyc_rows,
        "international": intl_rows[0] if intl_rows else None,
        "accounts": acct_rows,
        "cards": card_rows,
    }
