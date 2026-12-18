"""Rebuild the Saffron Bank SQLite database from sql/sqlite/saffron_bank.sql (Python standard library only).

Usage (run from the pack's top folder):
    python3 load/load_sqlite.py                  # replaces sql/sqlite/saffron_bank.db with a fresh build
    python3 load/load_sqlite.py --out demo.db    # builds a separate copy (use `python` on Windows)
"""
from __future__ import annotations

import argparse
import sqlite3
import sys
from pathlib import Path

PACK = Path(__file__).resolve().parent.parent
TABLES = ["branches", "customers", "kyc_records", "international_customers", "accounts", "cards",
          "transactions", "support_tickets", "loan_applications"]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sql", default=str(PACK / "sql" / "sqlite" / "saffron_bank.sql"))
    ap.add_argument("--out", default=str(PACK / "sql" / "sqlite" / "saffron_bank.db"))
    args = ap.parse_args()
    sql, out = Path(args.sql), Path(args.out)
    if not sql.exists():
        print(f"SQL script not found: {sql}", file=sys.stderr)
        return 1
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.exists():
        out.unlink()
    con = sqlite3.connect(out)
    con.executescript(sql.read_text(encoding="utf-8"))
    con.commit()
    print(f"Built {out}")
    for t in TABLES:
        print(f"  {t:<26}{con.execute(f'SELECT COUNT(*) FROM {t}').fetchone()[0]:>9,}")
    con.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
