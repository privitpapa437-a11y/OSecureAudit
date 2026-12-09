"""
Модуль доступу до реляційної бази даних SQLite (Database & Repository Layer).
Забезпечує збереження облікових записів користувачів із криптографічним
гешуванням паролів PBKDF2-HMAC-SHA256, результатів сканування ОС,
еталонних знімків цілісності файлів (FIM), історії моделювання доступу
та журналу подій інформаційної безпеки.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
DB_PATH = DATA_DIR / "osecure_audit.db"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def hash_password(password: str, salt: Optional[str] = None) -> str:
    """Обчислення криптостійкого гешу пароля за алгоритмом PBKDF2-HMAC-SHA256."""
    if salt is None:
        salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        120_000,
    )
    return f"pbkdf2_sha256$120000${salt}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Безпечна перевірка пароля зі сталим часом порівняння (hmac.compare_digest)."""
    try:
        algo, iterations_str, salt, digest_hex = stored_hash.split("$")
        if algo != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt.encode("utf-8"),
            int(iterations_str),
        )
        return hmac.compare_digest(dk.hex(), digest_hex)
    except Exception:
        return False


def get_connection() -> sqlite3.Connection:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db() -> None:
    """Створення таблиць реляційної БД та початкове наповнення демонстраційними даними."""
    conn = get_connection()
    cur = conn.cursor()

    cur.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            full_name TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('admin', 'auditor', 'operator')),
            clearance_level INTEGER NOT NULL DEFAULT 1,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS audit_scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target_os TEXT NOT NULL,
            scan_mode TEXT NOT NULL,
            hostname TEXT NOT NULL,
            kernel_version TEXT NOT NULL,
            total_checks INTEGER NOT NULL,
            passed_checks INTEGER NOT NULL,
            warn_checks INTEGER NOT NULL,
            failed_checks INTEGER NOT NULL,
            security_score REAL NOT NULL,
            risk_level TEXT NOT NULL,
            initiated_by TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS audit_findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER NOT NULL,
            check_code TEXT NOT NULL,
            category TEXT NOT NULL,
            title TEXT NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('PASS', 'WARN', 'FAIL')),
            severity TEXT NOT NULL CHECK(severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
            actual_value TEXT NOT NULL,
            expected_value TEXT NOT NULL,
            remediation TEXT NOT NULL,
            FOREIGN KEY (scan_id) REFERENCES audit_scans(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS fim_baselines (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            file_path TEXT UNIQUE NOT NULL,
            relative_name TEXT NOT NULL,
            os_subsystem TEXT NOT NULL,
            sha256_hash TEXT NOT NULL,
            hmac_signature TEXT NOT NULL,
            permissions_octal TEXT NOT NULL,
            file_size INTEGER NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS access_simulations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            subject_name TEXT NOT NULL,
            subject_role TEXT NOT NULL,
            subject_clearance TEXT NOT NULL,
            object_path TEXT NOT NULL,
            object_classification TEXT NOT NULL,
            operation TEXT NOT NULL,
            linux_decision TEXT NOT NULL,
            windows_decision TEXT NOT NULL,
            details_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS security_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_type TEXT NOT NULL,
            severity TEXT NOT NULL,
            module TEXT NOT NULL,
            actor TEXT NOT NULL,
            description TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        """
    )

    # Перевірка наявності стандартних користувачів
    existing_users = cur.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()["cnt"]
    if existing_users == 0:
        now = utc_now_iso()
        seed_users = [
            ("admin", "Адміністратор безпеки ОС", "admin", 3, hash_password("AdminOS#2026"), now),
            ("auditor", "Провідний ІБ-аудитор", "auditor", 2, hash_password("AuditOS#2026"), now),
            ("operator", "Системний оператор", "operator", 1, hash_password("OperOS#2026"), now),
        ]
        cur.executemany(
            """
            INSERT INTO users (username, full_name, role, clearance_level, password_hash, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            seed_users,
        )
        cur.execute(
            """
            INSERT INTO security_events (event_type, severity, module, actor, description, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                "SYSTEM_INIT",
                "INFO",
                "DatabaseModule",
                "system",
                "Ініціалізовано базу даних OSecureAudit та облікові записи з гешуванням PBKDF2-HMAC-SHA256.",
                now,
            ),
        )

    conn.commit()
    conn.close()


def log_security_event(
    event_type: str,
    severity: str,
    module: str,
    actor: str,
    description: str,
) -> None:
    conn = get_connection()
    conn.execute(
        """
        INSERT INTO security_events (event_type, severity, module, actor, description, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (event_type, severity, module, actor, description, utc_now_iso()),
    )
    conn.commit()
    conn.close()


def save_audit_scan(scan_data: Dict[str, Any], initiated_by: str = "admin") -> int:
    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO audit_scans (
            target_os, scan_mode, hostname, kernel_version,
            total_checks, passed_checks, warn_checks, failed_checks,
            security_score, risk_level, initiated_by, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            scan_data["target_os"],
            scan_data["scan_mode"],
            scan_data["hostname"],
            scan_data["kernel_version"],
            scan_data["summary"]["total"],
            scan_data["summary"]["passed"],
            scan_data["summary"]["warnings"],
            scan_data["summary"]["failed"],
            scan_data["security_score"],
            scan_data["risk_level"],
            initiated_by,
            scan_data["timestamp"],
        ),
    )
    scan_id = int(cur.lastrowid)

    for item in scan_data["findings"]:
        cur.execute(
            """
            INSERT INTO audit_findings (
                scan_id, check_code, category, title, status,
                severity, actual_value, expected_value, remediation
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan_id,
                item["code"],
                item["category"],
                item["title"],
                item["status"],
                item["severity"],
                item["actual"],
                item["expected"],
                item["remediation"],
            ),
        )

    conn.commit()
    conn.close()
    return scan_id


def get_recent_scans(limit: int = 10) -> List[Dict[str, Any]]:
    conn = get_connection()
    rows = conn.execute(
        "SELECT * FROM audit_scans ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_scan_details(scan_id: int) -> Optional[Dict[str, Any]]:
    conn = get_connection()
    scan = conn.execute("SELECT * FROM audit_scans WHERE id = ?", (scan_id,)).fetchone()
    if not scan:
        conn.close()
        return None
    findings = conn.execute(
        "SELECT * FROM audit_findings WHERE scan_id = ? ORDER BY id ASC", (scan_id,)
    ).fetchall()
    conn.close()
    result = dict(scan)
    result["findings"] = [dict(f) for f in findings]
    return result


def get_security_events(limit: int = 30) -> List[Dict[str, Any]]:
    conn = get_connection()
    rows = conn.execute(
        "SELECT * FROM security_events ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def save_access_simulation(record: Dict[str, Any]) -> None:
    conn = get_connection()
    conn.execute(
        """
        INSERT INTO access_simulations (
            subject_name, subject_role, subject_clearance,
            object_path, object_classification, operation,
            linux_decision, windows_decision, details_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            record["subject_name"],
            record["subject_role"],
            record["subject_clearance"],
            record["object_path"],
            record["object_classification"],
            record["operation"],
            record["linux_result"]["decision"],
            record["windows_result"]["decision"],
            json.dumps(record, ensure_ascii=False),
            utc_now_iso(),
        ),
    )
    conn.commit()
    conn.close()
