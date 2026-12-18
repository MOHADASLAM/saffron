"""User authentication and registration store for Customer, Support, Admin, and Analyst roles."""

from __future__ import annotations

import csv
import hashlib
import hmac
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

AUTH_ROLES = ("Customer", "Support", "Admin", "Analyst")
DEFAULT_DEMO_PASSWORD = "saffron123"
AUTH_CSV_COLUMNS = [
    "username",
    "display_name",
    "role",
    "email",
    "password_hash",
    "customer_id",
    "created_at",
]


@dataclass
class AuthUser:
    """Authenticated application user."""

    username: str
    display_name: str
    role: str
    email: str
    customer_id: str = ""


def _hash_password(password: str, salt: Optional[str] = None) -> str:
    salt_val = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt_val.encode("utf-8"),
        100_000,
    ).hex()
    return f"{salt_val}${dk}"


def _verify_password(password: str, stored_hash: str) -> bool:
    if "$" not in stored_hash:
        return False
    salt_val, expected_hex = stored_hash.split("$", 1)
    candidate = _hash_password(password, salt=salt_val).split("$", 1)[1]
    return hmac.compare_digest(candidate, expected_hex)


def normalize_auth_role(role: str) -> str:
    for r in AUTH_ROLES:
        if r.lower() == (role or "").strip().lower():
            return r
    raise ValueError(f"Unsupported role '{role}'. Must be one of: {', '.join(AUTH_ROLES)}")


class AuthStore:
    """CSV-backed user authentication and registration manager."""

    def __init__(
        self,
        auth_csv_path: str | Path = "data/auth_users.csv",
        staff_csv_path: str | Path = "data/users.csv",
    ) -> None:
        self.auth_csv_path = Path(auth_csv_path)
        self.staff_csv_path = Path(staff_csv_path)
        self._ensure_initialized()

    def _read_rows(self) -> List[Dict[str, str]]:
        if not self.auth_csv_path.exists():
            return []
        with self.auth_csv_path.open("r", encoding="utf-8", newline="") as fh:
            return list(csv.DictReader(fh))

    def _write_rows(self, rows: List[Dict[str, str]]) -> None:
        self.auth_csv_path.parent.mkdir(parents=True, exist_ok=True)
        with self.auth_csv_path.open("w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=AUTH_CSV_COLUMNS)
            writer.writeheader()
            for r in rows:
                writer.writerow({col: r.get(col, "") for col in AUTH_CSV_COLUMNS})

    def _ensure_initialized(self) -> None:
        existing = self._read_rows()
        existing_names = {r["username"].strip().lower() for r in existing if r.get("username")}
        added = False

        if self.staff_csv_path.exists():
            with self.staff_csv_path.open("r", encoding="utf-8", newline="") as fh:
                for row in csv.DictReader(fh):
                    uname = (row.get("username") or "").strip()
                    if not uname or uname.lower() in existing_names:
                        continue
                    existing.append(
                        {
                            "username": uname,
                            "display_name": (row.get("display_name") or uname).strip(),
                            "role": normalize_auth_role(row.get("role") or "Support"),
                            "email": (row.get("email") or "").strip(),
                            "password_hash": _hash_password(DEFAULT_DEMO_PASSWORD),
                            "customer_id": "",
                            "created_at": datetime.now(timezone.utc).isoformat(),
                        }
                    )
                    existing_names.add(uname.lower())
                    added = True

        if not self.auth_csv_path.exists() or added:
            self._write_rows(existing)

    def list_users(self) -> List[AuthUser]:
        return [
            AuthUser(
                username=r["username"],
                display_name=r["display_name"],
                role=r["role"],
                email=r["email"],
                customer_id=r.get("customer_id", ""),
            )
            for r in self._read_rows()
        ]

    def get_user(self, username: str) -> Optional[AuthUser]:
        target = (username or "").strip().lower()
        for r in self._read_rows():
            if r.get("username", "").strip().lower() == target:
                return AuthUser(
                    username=r["username"],
                    display_name=r["display_name"],
                    role=r["role"],
                    email=r["email"],
                    customer_id=r.get("customer_id", ""),
                )
        return None

    def register_user(
        self,
        *,
        username: str,
        display_name: str,
        role: str,
        email: str,
        password: str,
        customer_id: str = "",
    ) -> AuthUser:
        uname = (username or "").strip()
        dname = (display_name or "").strip()
        mail = (email or "").strip()
        if len(uname) < 3:
            raise ValueError("Username must be at least 3 characters.")
        if not dname:
            raise ValueError("Full / Display name is required.")
        if not mail or "@" not in mail:
            raise ValueError("Valid email address is required.")
        if len(password or "") < 6:
            raise ValueError("Password must be at least 6 characters.")

        norm_role = normalize_auth_role(role)
        rows = self._read_rows()
        if any(r.get("username", "").strip().lower() == uname.lower() for r in rows):
            raise ValueError(f"Username '{uname}' is already registered.")

        new_row = {
            "username": uname,
            "display_name": dname,
            "role": norm_role,
            "email": mail,
            "password_hash": _hash_password(password),
            "customer_id": (customer_id or "").strip(),
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        rows.append(new_row)
        self._write_rows(rows)
        return AuthUser(
            username=uname,
            display_name=dname,
            role=norm_role,
            email=mail,
            customer_id=new_row["customer_id"],
        )

    def authenticate(self, username: str, password: str) -> AuthUser:
        target = (username or "").strip().lower()
        for r in self._read_rows():
            if r.get("username", "").strip().lower() == target:
                if _verify_password(password or "", r.get("password_hash", "")):
                    return AuthUser(
                        username=r["username"],
                        display_name=r["display_name"],
                        role=r["role"],
                        email=r["email"],
                        customer_id=r.get("customer_id", ""),
                    )
                raise ValueError("Invalid password.")
        raise ValueError(f"User '{username}' not found.")

    def link_customer_id(self, username: str, customer_id: str) -> AuthUser:
        target = (username or "").strip().lower()
        rows = self._read_rows()
        updated_user: Optional[AuthUser] = None
        for r in rows:
            if r.get("username", "").strip().lower() == target:
                r["customer_id"] = customer_id.strip()
                updated_user = AuthUser(
                    username=r["username"],
                    display_name=r["display_name"],
                    role=r["role"],
                    email=r["email"],
                    customer_id=r["customer_id"],
                )
                break
        if updated_user is None:
            raise ValueError(f"User '{username}' not found.")
        self._write_rows(rows)
        return updated_user
