
import sqlite3
import json
from datetime import datetime

DATABASE_NAME = "security_lab.db"


def init_db():
    connection = sqlite3.connect(DATABASE_NAME)
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_time TEXT,
            status_code INTEGER,
            issues INTEGER,
            risk_level TEXT,
            results TEXT
        )
    """)

    connection.commit()
    connection.close()


def save_scan(assessment):
    connection = sqlite3.connect(DATABASE_NAME)
    cursor = connection.cursor()

    cursor.execute("""
        INSERT INTO scan_history
        (scan_time, status_code, issues, risk_level, results)
        VALUES (?, ?, ?, ?, ?)
    """, (
        assessment.get("scan_time"),
        assessment.get("status_code"),
        assessment.get("issues"),
        assessment.get("risk_level"),
        json.dumps(assessment.get("results", []))
    ))

    connection.commit()
    connection.close()


def get_scan_history():
    connection = sqlite3.connect(DATABASE_NAME)
    connection.row_factory = sqlite3.Row
    cursor = connection.cursor()

    cursor.execute("""
        SELECT * FROM scan_history
        ORDER BY id DESC
    """)

    history = [dict(row) for row in cursor.fetchall()]

    connection.close()
    return history


def get_scan_statistics():
    connection = sqlite3.connect(DATABASE_NAME)
    cursor = connection.cursor()

    cursor.execute("""
        SELECT COUNT(*), COALESCE(SUM(issues), 0)
        FROM scan_history
    """)

    total_scans, total_issues = cursor.fetchone()

    cursor.execute("""
        SELECT risk_level, COUNT(*)
        FROM scan_history
        GROUP BY risk_level
    """)

    risk_counts = {
        "LOW": 0,
        "MEDIUM": 0,
        "HIGH": 0
    }

    for risk_level, count in cursor.fetchall():
        if risk_level in risk_counts:
            risk_counts[risk_level] = count

    connection.close()

    return {
        "total_scans": total_scans,
        "total_issues": total_issues,
        "risk_counts": risk_counts
    }


def export_scan_history():
    connection = sqlite3.connect(DATABASE_NAME)
    cursor = connection.cursor()

    cursor.execute("""
        SELECT id, scan_time, status_code, issues, risk_level, results
        FROM scan_history
        ORDER BY id DESC
    """)

    history = cursor.fetchall()
    connection.close()

    return history


def get_scan_by_id(scan_id):
    connection = sqlite3.connect(DATABASE_NAME)
    connection.row_factory = sqlite3.Row
    cursor = connection.cursor()

    cursor.execute("""
        SELECT * FROM scan_history
        WHERE id = ?
    """, (scan_id,))

    row = cursor.fetchone()
    connection.close()

    if row is None:
        return None

    scan = dict(row)

    scan["results"] = json.loads(scan["results"])

    return scan

