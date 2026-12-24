import os
import sqlite3
import time

from dotenv import load_dotenv

load_dotenv()

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

DATA_DIR = os.getenv("CYBERSHIELD_DATA_DIR", "").strip()

if not DATA_DIR:
    DATA_DIR = BASE_DIR

os.makedirs(DATA_DIR, exist_ok=True)

DB_PATH = os.path.join(DATA_DIR, "cybershield.db")


def get_connection():
    os.makedirs(DATA_DIR, exist_ok=True)

    connection = sqlite3.connect(DB_PATH, timeout=10)
    connection.row_factory = sqlite3.Row
    return connection


def init_db():
    connection = get_connection()

    try:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS security_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                description TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS scan_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                scan_type TEXT NOT NULL,
                findings TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS login_attempts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                client_ip TEXT NOT NULL,
                attempted_at REAL NOT NULL
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_login_attempts_ip_time
            ON login_attempts (client_ip, attempted_at)
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS api_requests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                client_ip TEXT NOT NULL,
                requested_at REAL NOT NULL
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_api_requests_ip_time
            ON api_requests (client_ip, requested_at)
        """)

        connection.commit()

    finally:
        connection.close()


def get_login_attempt_count(client_ip, window_seconds=300):
    cutoff = time.time() - window_seconds
    connection = get_connection()

    try:
        result = connection.execute(
            """
            SELECT COUNT(*) AS total
            FROM login_attempts
            WHERE client_ip = ? AND attempted_at >= ?
            """,
            (client_ip, cutoff)
        ).fetchone()

        return result["total"]

    finally:
        connection.close()


def record_login_failure(client_ip, window_seconds=300):
    now = time.time()
    cutoff = now - window_seconds
    connection = get_connection()

    try:
        connection.execute("BEGIN IMMEDIATE")

        connection.execute(
            "DELETE FROM login_attempts WHERE attempted_at < ?",
            (cutoff,)
        )

        connection.execute(
            """
            INSERT INTO login_attempts (client_ip, attempted_at)
            VALUES (?, ?)
            """,
            (client_ip, now)
        )

        result = connection.execute(
            """
            SELECT COUNT(*) AS total
            FROM login_attempts
            WHERE client_ip = ? AND attempted_at >= ?
            """,
            (client_ip, cutoff)
        ).fetchone()

        connection.commit()
        return result["total"]

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def clear_login_failures(client_ip):
    connection = get_connection()

    try:
        connection.execute(
            "DELETE FROM login_attempts WHERE client_ip = ?",
            (client_ip,)
        )
        connection.commit()

    finally:
        connection.close()


def add_event(event_type, severity, description):
    connection = get_connection()

    try:
        connection.execute(
            """
            INSERT INTO security_events
            (event_type, severity, description)
            VALUES (?, ?, ?)
            """,
            (event_type, severity, description)
        )
        connection.commit()

    finally:
        connection.close()


def get_events():
    connection = get_connection()

    try:
        events = connection.execute(
            """
            SELECT * FROM security_events
            ORDER BY id DESC
            """
        ).fetchall()

        return [dict(event) for event in events]

    finally:
        connection.close()


def add_scan_result(target, scan_type, findings):
    connection = get_connection()

    try:
        connection.execute(
            """
            INSERT INTO scan_results
            (target, scan_type, findings)
            VALUES (?, ?, ?)
            """,
            (target, scan_type, findings)
        )
        connection.commit()

    finally:
        connection.close()


def get_scan_results(limit=None):
    connection = get_connection()

    try:
        if limit is None:
            results = connection.execute(
                """
                SELECT * FROM scan_results
                ORDER BY id DESC
                """
            ).fetchall()

        else:
            results = connection.execute(
                """
                SELECT * FROM scan_results
                ORDER BY id DESC
                LIMIT ?
                """,
                (max(1, min(int(limit), 100)),)
            ).fetchall()

        return [dict(result) for result in results]

    finally:
        connection.close()



def consume_scan_request(client_ip, limit=5, window_seconds=300):
    now = time.time()
    cutoff = now - window_seconds
    connection = get_connection()

    try:
        connection.execute("BEGIN IMMEDIATE")

        connection.execute(
            "DELETE FROM api_requests WHERE requested_at < ?",
            (cutoff,)
        )

        result = connection.execute(
            """
            SELECT COUNT(*) AS total
            FROM api_requests
            WHERE client_ip = ? AND requested_at >= ?
            """,
            (client_ip, cutoff)
        ).fetchone()

        if result["total"] >= limit:
            connection.commit()
            return False

        connection.execute(
            """
            INSERT INTO api_requests (client_ip, requested_at)
            VALUES (?, ?)
            """,
            (client_ip, now)
        )

        connection.commit()
        return True

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()
