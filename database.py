
import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone

from werkzeug.security import generate_password_hash, check_password_hash


DATABASE_NAME = "security_lab.db"

# Render persistent disk par DATABASE_PATH environment variable set kiya ja sakta hai.
DATABASE_PATH = os.environ.get(
    "DATABASE_PATH",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), DATABASE_NAME)
)


@contextmanager
def get_connection():
    """Create and safely close a SQLite database connection."""
    connection = sqlite3.connect(
        DATABASE_PATH,
        timeout=15
    )
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA busy_timeout = 15000")

    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def current_timestamp():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def init_db():
    """Create tables and safely migrate the existing scan history."""

    with get_connection() as connection:

        connection.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 1
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS websites (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                name TEXT NOT NULL,
                url TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id)
                    ON DELETE CASCADE,
                UNIQUE (user_id, url)
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_time TEXT,
                status_code INTEGER,
                issues INTEGER,
                risk_level TEXT,
                results TEXT,
                user_id INTEGER,
                website_id INTEGER,
                FOREIGN KEY (user_id) REFERENCES users(id)
                    ON DELETE SET NULL,
                FOREIGN KEY (website_id) REFERENCES websites(id)
                    ON DELETE SET NULL
            )
        """)

        # Migrate existing databases without deleting old scan records.
        existing_columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(scan_history)"
            ).fetchall()
        }

        if "user_id" not in existing_columns:
            connection.execute("""
                ALTER TABLE scan_history
                ADD COLUMN user_id INTEGER
                REFERENCES users(id) ON DELETE SET NULL
            """)

        if "website_id" not in existing_columns:
            connection.execute("""
                ALTER TABLE scan_history
                ADD COLUMN website_id INTEGER
                REFERENCES websites(id) ON DELETE SET NULL
            """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_scan_history_user
            ON scan_history(user_id)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_scan_history_website
            ON scan_history(website_id)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_scan_history_time
            ON scan_history(scan_time)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_websites_user
            ON websites(user_id)
        """)


# ---------------- USER ACCOUNT FUNCTIONS ----------------

def create_user(username, email, password):
    """Create a user account with a securely hashed password."""

    password_hash = generate_password_hash(password)

    with get_connection() as connection:
        cursor = connection.execute("""
            INSERT INTO users (
                username, email, password_hash, created_at
            )
            VALUES (?, ?, ?, ?)
        """, (
            username.strip(),
            email.strip().lower(),
            password_hash,
            current_timestamp()
        ))

        return cursor.lastrowid


def get_user_by_email(email):
    with get_connection() as connection:
        row = connection.execute("""
            SELECT id, username, email, password_hash,
                   created_at, is_active
            FROM users
            WHERE email = ?
        """, (email.strip().lower(),)).fetchone()

        return dict(row) if row else None


def get_user_by_id(user_id):
    with get_connection() as connection:
        row = connection.execute("""
            SELECT id, username, email, created_at, is_active
            FROM users
            WHERE id = ?
        """, (user_id,)).fetchone()

        return dict(row) if row else None


def verify_user_password(email, password):
    user = get_user_by_email(email)

    if not user or not user["is_active"]:
        return None

    if not check_password_hash(user["password_hash"], password):
        return None

    return {
        "id": user["id"],
        "username": user["username"],
        "email": user["email"]
    }


# ---------------- WEBSITE MANAGEMENT FUNCTIONS ----------------

def add_website(user_id, name, url):
    with get_connection() as connection:
        cursor = connection.execute("""
            INSERT INTO websites (
                user_id, name, url, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?)
        """, (
            user_id,
            name.strip(),
            url.strip(),
            current_timestamp(),
            current_timestamp()
        ))

        return cursor.lastrowid


def get_user_websites(user_id):
    with get_connection() as connection:
        rows = connection.execute("""
            SELECT *
            FROM websites
            WHERE user_id = ?
            ORDER BY id DESC
        """, (user_id,)).fetchall()

        return [dict(row) for row in rows]


def get_website_by_id(website_id, user_id):
    with get_connection() as connection:
        row = connection.execute("""
            SELECT *
            FROM websites
            WHERE id = ? AND user_id = ?
        """, (website_id, user_id)).fetchone()

        return dict(row) if row else None


def update_website(website_id, user_id, name, url):
    with get_connection() as connection:
        cursor = connection.execute("""
            UPDATE websites
            SET name = ?, url = ?, updated_at = ?
            WHERE id = ? AND user_id = ?
        """, (
            name.strip(),
            url.strip(),
            current_timestamp(),
            website_id,
            user_id
        ))

        return cursor.rowcount > 0


def delete_website(website_id, user_id):
    with get_connection() as connection:
        cursor = connection.execute("""
            DELETE FROM websites
            WHERE id = ? AND user_id = ?
        """, (website_id, user_id))

        return cursor.rowcount > 0


# ---------------- SCAN HISTORY FUNCTIONS ----------------

def save_scan(assessment, user_id=None, website_id=None):
    """Save a scan. New authenticated scans should include both owner IDs."""

    with get_connection() as connection:
        cursor = connection.execute("""
            INSERT INTO scan_history (
                scan_time, status_code, issues,
                risk_level, results, user_id, website_id
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            assessment.get("scan_time"),
            assessment.get("status_code"),
            assessment.get("issues"),
            assessment.get("risk_level"),
            json.dumps(assessment.get("results", [])),
            user_id,
            website_id
        ))

        return cursor.lastrowid


def get_scan_history(user_id=None):
    """Legacy-compatible history function. Pass user_id for scoped access."""

    with get_connection() as connection:

        if user_id is None:
            rows = connection.execute("""
                SELECT *
                FROM scan_history
                ORDER BY id DESC
            """).fetchall()
        else:
            rows = connection.execute("""
                SELECT *
                FROM scan_history
                WHERE user_id = ?
                ORDER BY id DESC
            """, (user_id,)).fetchall()

        return [dict(row) for row in rows]


def get_scan_statistics(user_id=None):
    """Return scan statistics, optionally restricted to one user."""

    with get_connection() as connection:

        if user_id is None:
            condition = ""
            parameters = ()
        else:
            condition = "WHERE user_id = ?"
            parameters = (user_id,)

        summary = connection.execute(f"""
            SELECT
                COUNT(*) AS total_scans,
                COALESCE(SUM(issues), 0) AS total_issues
            FROM scan_history
            {condition}
        """, parameters).fetchone()

        risk_rows = connection.execute(f"""
            SELECT risk_level, COUNT(*) AS count
            FROM scan_history
            {condition}
            GROUP BY risk_level
        """, parameters).fetchall()

        risk_counts = {
            "LOW": 0,
            "MEDIUM": 0,
            "HIGH": 0
        }

        for row in risk_rows:
            if row["risk_level"] in risk_counts:
                risk_counts[row["risk_level"]] = row["count"]

        return {
            "total_scans": summary["total_scans"],
            "total_issues": summary["total_issues"],
            "risk_counts": risk_counts
        }


def export_scan_history(user_id=None):
    """Return the legacy-compatible tuple format used by report exports."""

    with get_connection() as connection:

        if user_id is None:
            rows = connection.execute("""
                SELECT id, scan_time, status_code, issues,
                       risk_level, results
                FROM scan_history
                ORDER BY id DESC
            """).fetchall()
        else:
            rows = connection.execute("""
                SELECT id, scan_time, status_code, issues,
                       risk_level, results
                FROM scan_history
                WHERE user_id = ?
                ORDER BY id DESC
            """, (user_id,)).fetchall()

        return [tuple(row) for row in rows]


def get_scan_by_id(scan_id, user_id=None):
    """Fetch one scan, optionally enforcing its owner."""

    with get_connection() as connection:

        if user_id is None:
            row = connection.execute("""
                SELECT *
                FROM scan_history
                WHERE id = ?
            """, (scan_id,)).fetchone()
        else:
            row = connection.execute("""
                SELECT *
                FROM scan_history
                WHERE id = ? AND user_id = ?
            """, (scan_id, user_id)).fetchone()

        if row is None:
            return None

        scan = dict(row)

        try:
            scan["results"] = json.loads(scan["results"] or "[]")
        except (json.JSONDecodeError, TypeError):
            scan["results"] = []

        return scan
