# Store users and prompts in PostgreSQL or MySQL

By default the app uses a local SQLite file. To use PostgreSQL or MySQL instead you only set a few
environment variables. No code changes. Every prompt is saved in the `prompts` table with the user's id
(plus decision, scores, risk out of 10, and the safe rewrite if there was one), so each user's history is separate.

## 1. Create an empty database (once)
PostgreSQL (pgAdmin or psql):   `CREATE DATABASE enterprise_shield;`
MySQL (Workbench or mysql):     `CREATE DATABASE enterprise_shield CHARACTER SET utf8mb4;`
The app creates all tables by itself on first start.

## 2. Install the drivers
    python -m pip install -r requirements.txt

## 3. Set your settings in PowerShell, then start the app (same window)
PostgreSQL:
    $env:DB_TYPE="postgresql"; $env:DB_HOST="localhost"; $env:DB_PORT="5432"
    $env:DB_NAME="enterprise_shield"; $env:DB_USER="postgres"; $env:DB_PASSWORD="your-password"
    python -m streamlit run app.py
MySQL:
    $env:DB_TYPE="mysql"; $env:DB_HOST="localhost"; $env:DB_PORT="3306"
    $env:DB_NAME="enterprise_shield"; $env:DB_USER="root"; $env:DB_PASSWORD="your-password"
    python -m streamlit run app.py
Use these separate settings (not DATABASE_URL) when the password contains characters like `@ : / #`.
The variables only last for that PowerShell window, so the password is never saved in a project file.
The admin screen shows "Data is stored in PostgreSQL / MySQL" when it is connected.

## 4. Bring over existing accounts (optional)
With the settings above still set:
    python migrate_sqlite_to_sql.py
It copies users, prompts, labels and alerts from `enterprise_shield.db`. The old file is only read.

## Troubleshooting
* "Connection refused": the database server is not running (start the PostgreSQL / MySQL service).
* "password authentication failed" / "Access denied": wrong user or password. MySQL's user is usually `root`, PostgreSQL's `postgres`.
* "Unknown database" / "database does not exist": do step 1.
* Never put the password in a file you share, upload or submit.
