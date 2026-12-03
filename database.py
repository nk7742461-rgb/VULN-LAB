import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone

from werkzeug.security import generate_password_hash, check_password_hash


DATABASE_NAME = "security_lab.db"

DATABASE_PATH = os.environ.get(
    "DATABASE_PATH",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), DATABASE_NAME)
)


@contextmanager
def get_connection():
    """Create and safely close a SQLite database connection."""
    connection = sqlite3.connect(DATABASE_PATH, timeout=15)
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


def _require_user_id(user_id):
    """Require a valid authenticated user ID."""
    if isinstance(user_id, bool) or not isinstance(user_id, int) or user_id <= 0:
        raise ValueError("A valid authenticated user_id is required.")
    return user_id


def _require_record_id(record_id, field_name="id"):
    """Require a valid positive database record ID."""
    if isinstance(record_id, bool) or not isinstance(record_id, int) or record_id <= 0:
        raise ValueError(f"A valid {field_name} is required.")
    return record_id


def _validate_website_fields(name, url):
    """Perform basic database-level website field validation."""
    if not isinstance(name, str) or not name.strip():
        raise ValueError("Website name is required.")

    if not isinstance(url, str) or not url.strip():
        raise ValueError("Website URL is required.")

    name = name.strip()
    url = url.strip()

    if len(name) > 120:
        raise ValueError("Website name must not exceed 120 characters.")

    if len(url) > 2048:
        raise ValueError("Website URL must not exceed 2048 characters.")

    return name, url


def init_db():
    """Create tables and safely migrate existing scan history."""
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
            CREATE TABLE IF NOT EXISTS password_reset_tokens (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                token_hash TEXT NOT NULL UNIQUE,
                expires_at TEXT NOT NULL,
                used_at TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_password_reset_user
            ON password_reset_tokens(user_id)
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



def create_password_reset_token(user_id, token_hash, expires_at):
    user_id = _require_user_id(user_id)

    if not isinstance(token_hash, str) or len(token_hash) != 64:
        raise ValueError("Invalid reset token hash.")

    if not isinstance(expires_at, str):
        raise ValueError("Invalid token expiry.")

    with get_connection() as connection:
        connection.execute("""
            DELETE FROM password_reset_tokens
            WHERE user_id = ? AND used_at IS NULL
        """, (user_id,))

        connection.execute("""
            INSERT INTO password_reset_tokens
                (user_id, token_hash, expires_at, created_at)
            VALUES (?, ?, ?, ?)
        """, (user_id, token_hash, expires_at, current_timestamp()))


def get_password_reset_user(token_hash):
    if not isinstance(token_hash, str) or len(token_hash) != 64:
        return None

    with get_connection() as connection:
        row = connection.execute("""
            SELECT u.id, u.username, u.email
            FROM password_reset_tokens AS t
            JOIN users AS u ON u.id = t.user_id
            WHERE t.token_hash = ?
              AND t.used_at IS NULL
              AND t.expires_at > ?
              AND u.is_active = 1
        """, (token_hash, current_timestamp())).fetchone()

        return dict(row) if row else None


def complete_password_reset(token_hash, new_password):
    if not isinstance(token_hash, str) or len(token_hash) != 64:
        return False

    if not isinstance(new_password, str) or len(new_password) < 12:
        return False

    password_hash = generate_password_hash(new_password)

    with get_connection() as connection:
        row = connection.execute("""
            SELECT t.id, t.user_id
            FROM password_reset_tokens AS t
            JOIN users AS u ON u.id = t.user_id
            WHERE t.token_hash = ?
              AND t.used_at IS NULL
              AND t.expires_at > ?
              AND u.is_active = 1
        """, (token_hash, current_timestamp())).fetchone()

        if row is None:
            return False

        connection.execute("""
            UPDATE users
            SET password_hash = ?
            WHERE id = ?
        """, (password_hash, row["user_id"]))

        connection.execute("""
            UPDATE password_reset_tokens
            SET used_at = ?
            WHERE id = ? AND used_at IS NULL
        """, (current_timestamp(), row["id"]))

        connection.execute("""
            DELETE FROM password_reset_tokens
            WHERE user_id = ? AND id != ?
        """, (row["user_id"], row["id"]))

        return True


# ---------------- USER ACCOUNT FUNCTIONS ----------------

def create_user(username, email, password):
    """Create a user account with a securely hashed password."""
    if not all(isinstance(value, str) for value in (username, email, password)):
        raise ValueError("Username, email and password must be text.")

    if not username.strip() or not email.strip() or not password:
        raise ValueError("Username, email and password are required.")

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
    if not isinstance(email, str):
        return None

    with get_connection() as connection:
        row = connection.execute("""
            SELECT id, username, email, password_hash,
                   created_at, is_active
            FROM users
            WHERE email = ?
        """, (email.strip().lower(),)).fetchone()

        return dict(row) if row else None


def get_user_by_id(user_id):
    _require_user_id(user_id)

    with get_connection() as connection:
        row = connection.execute("""
            SELECT id, username, email, created_at, is_active
            FROM users
            WHERE id = ?
        """, (user_id,)).fetchone()

        return dict(row) if row else None


def verify_user_password(email, password):
    if not isinstance(email, str) or not isinstance(password, str):
        return None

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
    user_id = _require_user_id(user_id)
    name, url = _validate_website_fields(name, url)

    with get_connection() as connection:
        user = connection.execute(
            "SELECT id FROM users WHERE id = ? AND is_active = 1",
            (user_id,)
        ).fetchone()

        if user is None:
            raise ValueError("Active user account was not found.")

        cursor = connection.execute("""
            INSERT INTO websites (
                user_id, name, url, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?)
        """, (
            user_id,
            name,
            url,
            current_timestamp(),
            current_timestamp()
        ))

        return cursor.lastrowid


def get_user_websites(user_id):
    user_id = _require_user_id(user_id)

    with get_connection() as connection:
        rows = connection.execute("""
            SELECT *
            FROM websites
            WHERE user_id = ?
            ORDER BY id DESC
        """, (user_id,)).fetchall()

        return [dict(row) for row in rows]


def get_website_by_id(website_id, user_id):
    website_id = _require_record_id(website_id, "website_id")
    user_id = _require_user_id(user_id)

    with get_connection() as connection:
        row = connection.execute("""
            SELECT *
            FROM websites
            WHERE id = ? AND user_id = ?
        """, (website_id, user_id)).fetchone()

        return dict(row) if row else None


def update_website(website_id, user_id, name, url):
    website_id = _require_record_id(website_id, "website_id")
    user_id = _require_user_id(user_id)
    name, url = _validate_website_fields(name, url)

    with get_connection() as connection:
        cursor = connection.execute("""
            UPDATE websites
            SET name = ?, url = ?, updated_at = ?
            WHERE id = ? AND user_id = ?
        """, (
            name,
            url,
            current_timestamp(),
            website_id,
            user_id
        ))

        return cursor.rowcount > 0


def delete_website(website_id, user_id):
    website_id = _require_record_id(website_id, "website_id")
    user_id = _require_user_id(user_id)

    with get_connection() as connection:
        cursor = connection.execute("""
            DELETE FROM websites
            WHERE id = ? AND user_id = ?
        """, (website_id, user_id))

        return cursor.rowcount > 0


# ---------------- SCAN HISTORY FUNCTIONS ----------------

def save_scan(assessment, user_id, website_id=None):
    """Save a scan only for its authenticated owner."""
    user_id = _require_user_id(user_id)

    if not isinstance(assessment, dict):
        raise ValueError("Assessment must be a dictionary.")

    if website_id is not None:
        website_id = _require_record_id(website_id, "website_id")

    results_json = json.dumps(assessment.get("results", []))

    with get_connection() as connection:

        user = connection.execute(
            "SELECT id FROM users WHERE id = ? AND is_active = 1",
            (user_id,)
        ).fetchone()

        if user is None:
            raise ValueError("Active user account was not found.")

        if website_id is not None:
            website = connection.execute("""
                SELECT id
                FROM websites
                WHERE id = ? AND user_id = ?
            """, (website_id, user_id)).fetchone()

            if website is None:
                raise ValueError("Website does not belong to this user.")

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
            results_json,
            user_id,
            website_id
        ))

        return cursor.lastrowid


def get_scan_history(user_id):
    user_id = _require_user_id(user_id)

    with get_connection() as connection:
        rows = connection.execute("""
            SELECT *
            FROM scan_history
            WHERE user_id = ?
            ORDER BY id DESC
        """, (user_id,)).fetchall()

        return [dict(row) for row in rows]


def get_scan_statistics(user_id):
    user_id = _require_user_id(user_id)

    with get_connection() as connection:
        summary = connection.execute("""
            SELECT
                COUNT(*) AS total_scans,
                COALESCE(SUM(issues), 0) AS total_issues
            FROM scan_history
            WHERE user_id = ?
        """, (user_id,)).fetchone()

        risk_rows = connection.execute("""
            SELECT risk_level, COUNT(*) AS count
            FROM scan_history
            WHERE user_id = ?
            GROUP BY risk_level
        """, (user_id,)).fetchall()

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


def export_scan_history(user_id):
    user_id = _require_user_id(user_id)

    with get_connection() as connection:
        rows = connection.execute("""
            SELECT id, scan_time, status_code, issues,
                   risk_level, results
            FROM scan_history
            WHERE user_id = ?
            ORDER BY id DESC
        """, (user_id,)).fetchall()

        return [tuple(row) for row in rows]


def get_scan_by_id(scan_id, user_id):
    scan_id = _require_record_id(scan_id, "scan_id")
    user_id = _require_user_id(user_id)

    with get_connection() as connection:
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
