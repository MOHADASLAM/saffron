# Loading the Saffron Bank database

Run every command from the pack's top folder, the one that contains `docker-compose.yml`. The main `README.md` has the details.

| Backend | Steps |
|---|---|
| **SQLite** | Nothing to do: open `sql/sqlite/saffron_bank.db`. To rebuild it fresh, run `python3 load/load_sqlite.py` (`python` on Windows; Python 3.8+, no packages needed). Add `--out my.db` to build a separate copy instead of replacing the shipped file. |
| **PostgreSQL 16 + MySQL 8.0 (Docker)** | Run `docker compose up -d` (the first run downloads about 1.3 GB of images), wait until `docker compose ps` shows both services as healthy (1–3 minutes on first start), then connect on `127.0.0.1:55432` (PostgreSQL) or `127.0.0.1:53306` (MySQL). To reset, run `docker compose down -v && docker compose up -d`. |
| **PostgreSQL (own install)** | Run `createdb saffron_bank`, then `psql -d saffron_bank -f sql/postgres/01_schema.sql`, then `psql -d saffron_bank -f sql/postgres/02_data.sql`. |
| **MySQL 8.0 (own install)** | Run `mysql --default-character-set=utf8mb4 -u root -p -e "source sql/mysql/01_schema.sql"`, then the same command with `02_data.sql`. |

Expected row counts: branches 60, customers 5,000, kyc_records 5,400, international_customers 300, accounts 8,000, cards 6,000, transactions 100,000, support_tickets 3,000, loan_applications 1,500.
