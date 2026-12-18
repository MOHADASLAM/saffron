# Saffron Bank Ltd — Smart Data Masking System (B1)

A lightweight, database-agnostic security layer that connects to SQLite, PostgreSQL, or MySQL, automatically profiles schema metadata and stratified data samples to classify PII fields (`policy.json`), enforces read-only `SELECT` queries via `sqlglot` AST inspection, and dynamically masks results per role (`Admin`, `Support`, `Analyst`) without mutating underlying tables.

## Project Layout

```text
saffron_masking/
├── config/
│   └── default_rules.py   # Alias dictionaries, regexes, sensitivity tags, role policy matrix
├── scanner/
│   ├── profiler.py        # Schema metadata + stratified row & non-null column sampling
│   └── detector.py        # Rule + Regex + Luhn + JSON/Free-text scanner -> policy.json
├── engine/
│   ├── adapters.py        # Unified read-only adapter (SQLite, PostgreSQL, MySQL)
│   ├── sql_guard.py       # sqlglot AST guard: SELECT-only, SELECT * expansion, alias lineage
│   ├── masker.py          # Admin / Support / Analyst transforms + Hinglish/JSON scrubber
│   └── audit.py           # Thread-safe append-only audit_log.jsonl logger
├── api/
│   └── server.py          # FastAPI REST endpoints (/scan, /policy, /query, /users, /audit)
├── ui/
│   └── app.py             # Interactive Streamlit dashboard
└── tests/
    ├── test_scanner.py
    ├── test_masking_and_sql.py
    └── test_immutability.py
```

## Quickstart

### 1. Install Dependencies

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Verify / Seed SQLite Database

If using the official pack, place `sql/sqlite/saffron_bank.db` and `data/users.csv` in the workspace. To generate a local synthetic test database matching the exact 9-table schema:

```bash
python3 load/seed_demo_db.py
```

### 3. Run Automated Tests

```bash
pytest -v saffron_masking/tests
```

### 4. Start the FastAPI Backend

```bash
uvicorn saffron_masking.api.server:app --reload --port 8000
```

Key endpoints:
- `POST /scan` — Profile database and generate `policy.json`
- `GET /policy` — Inspect current PII classification tags and role strategies
- `POST /policy/override` — Customize role masking strategy for a column
- `POST /query` — Execute a guarded `SELECT` query with role-based masking
- `GET /users` — List demo users from `data/users.csv`
- `GET /audit` — Inspect recent `audit_log.jsonl` records

### 5. Launch the Streamlit Dashboard

```bash
streamlit run saffron_masking/ui/app.py
```

## Switching Backends (PostgreSQL / MySQL)

Set `SAFFRON_DB_URL` or pass `db_target` in API/UI requests:
- SQLite: `sql/sqlite/saffron_bank.db`
- PostgreSQL: `postgresql://saffron:saffron_local_only@127.0.0.1:55432/saffron_bank`
- MySQL: `mysql://saffron:saffron_local_only@127.0.0.1:53306/saffron_bank`
