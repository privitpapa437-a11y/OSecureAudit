"""
Головний серверний контролер вебплатформи OSecureAudit (FastAPI Application).
Об'єднує модулі ScannerModule, ComparatorModule, AccessPolicyModule,
IntegrityModule та AuthAuditModule у єдиний RESTful API і обслуговує вебінтерфейс.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from .access_control import PRESET_SCENARIOS, simulate_access_request
from .comparator import evaluate_os_comparison
from .database import (
    BASE_DIR,
    get_connection,
    get_recent_scans,
    get_scan_details,
    get_security_events,
    hash_password,
    init_db,
    log_security_event,
    save_access_simulation,
    save_audit_scan,
    utc_now_iso,
    verify_password,
)
from .integrity import (
    ensure_clean_files_and_baseline,
    simulate_tampering_attack,
    verify_integrity,
)
from .scanner import execute_audit_scan

FRONTEND_DIR = BASE_DIR / "frontend"


class LoginRequest(BaseModel):
    username: str
    password: str


class RegisterRequest(BaseModel):
    username: str
    full_name: str
    password: str
    role: str = "auditor"


class ScanRequest(BaseModel):
    mode: str = "linux_live"
    actor: str = "admin"


class AccessSimRequest(BaseModel):
    subject_name: str = "auditor"
    subject_role: str = "sec_auditors"
    subject_clearance: str = "SECRET"
    subject_integrity: str = "HIGH"
    object_path: str = "/etc/security/audit_policy.conf"
    owner_user: str = "root"
    owner_group: str = "sec_auditors"
    posix_mode: str = "0640"
    object_classification: str = "SECRET"
    object_integrity: str = "HIGH"
    ntfs_allow_roles: List[str] = ["Administrators", "sec_auditors"]
    ntfs_deny_roles: List[str] = ["Guests"]
    selinux_enforcing: bool = True
    operation: str = "READ"
    actor: str = "admin"


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    ensure_clean_files_and_baseline(actor="system")
    # Якщо сканувань ще немає, виконуємо початковий живий скан Linux + еталон Windows
    if not get_recent_scans(limit=1):
        live_res = execute_audit_scan("linux_live")
        save_audit_scan(live_res, initiated_by="system")
        win_res = execute_audit_scan("windows_enterprise")
        save_audit_scan(win_res, initiated_by="system")
    yield


app = FastAPI(
    title="OSecureAudit API",
    description="Програмна система аудиту захищеності та порівняльного аналізу технологій безпеки ОС Linux та Windows",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/dashboard")
def api_dashboard() -> Dict[str, Any]:
    scans = get_recent_scans(limit=8)
    latest_scan = get_scan_details(scans[0]["id"]) if scans else None
    fim_state = verify_integrity(actor="system", log_event=False)
    comp = evaluate_os_comparison("balanced")
    events = get_security_events(limit=12)

    return {
        "latest_scan": latest_scan,
        "recent_scans": scans,
        "fim_summary": {
            "total_files": fim_state["total_files"],
            "intact_files": fim_state["intact_files"],
            "compromised_files": fim_state["compromised_files"],
            "overall_status": fim_state["overall_status"],
        },
        "comparison_overview": {
            "linux_score": comp["linux_total_score"],
            "windows_score": comp["windows_total_score"],
            "domains": comp["domains"],
        },
        "recent_events": events,
    }


@app.post("/api/auth/login")
def api_login(req: LoginRequest) -> Dict[str, Any]:
    conn = get_connection()
    row = conn.execute(
        "SELECT * FROM users WHERE username = ?", (req.username.strip(),)
    ).fetchone()
    conn.close()

    if not row or not verify_password(req.password, row["password_hash"]):
        log_security_event(
            event_type="AUTH_FAILED",
            severity="HIGH",
            module="AuthAuditModule",
            actor=req.username,
            description=f"Невдала спроба автентифікації облікового запису «{req.username}».",
        )
        raise HTTPException(status_code=401, detail="Невірний логін або пароль")

    log_security_event(
        event_type="AUTH_SUCCESS",
        severity="INFO",
        module="AuthAuditModule",
        actor=row["username"],
        description=f"Успішний вхід користувача «{row['full_name']}» (роль: {row['role']}).",
    )
    return {
        "id": row["id"],
        "username": row["username"],
        "full_name": row["full_name"],
        "role": row["role"],
        "clearance_level": row["clearance_level"],
    }


@app.post("/api/auth/register")
def api_register(req: RegisterRequest) -> Dict[str, Any]:
    uname = req.username.strip()
    if len(uname) < 3 or len(req.password) < 6:
        raise HTTPException(
            status_code=400,
            detail="Логін має містити щонайменше 3 символи, а пароль — не менше 6 символів.",
        )
    role = req.role if req.role in ("admin", "auditor", "operator") else "operator"
    clearance = {"admin": 3, "auditor": 2, "operator": 1}[role]

    conn = get_connection()
    exists = conn.execute("SELECT id FROM users WHERE username = ?", (uname,)).fetchone()
    if exists:
        conn.close()
        raise HTTPException(status_code=409, detail="Користувач із таким логіном уже існує")

    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO users (username, full_name, role, clearance_level, password_hash, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (uname, req.full_name.strip(), role, clearance, hash_password(req.password), utc_now_iso()),
    )
    user_id = cur.lastrowid
    conn.commit()
    conn.close()

    log_security_event(
        event_type="USER_REGISTERED",
        severity="INFO",
        module="AuthAuditModule",
        actor=uname,
        description=f"Зареєстровано нового користувача «{req.full_name}» із роллю {role} (PBKDF2-HMAC-SHA256).",
    )
    return {
        "id": user_id,
        "username": uname,
        "full_name": req.full_name.strip(),
        "role": role,
        "clearance_level": clearance,
    }


@app.get("/api/users")
def api_users() -> List[Dict[str, Any]]:
    conn = get_connection()
    rows = conn.execute(
        "SELECT id, username, full_name, role, clearance_level, created_at FROM users ORDER BY id ASC"
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


@app.post("/api/scan")
def api_run_scan(req: ScanRequest) -> Dict[str, Any]:
    scan_data = execute_audit_scan(req.mode)
    scan_id = save_audit_scan(scan_data, initiated_by=req.actor)
    log_security_event(
        event_type="OS_AUDIT_SCAN",
        severity="INFO" if scan_data["security_score"] >= 75 else "WARN",
        module="ScannerModule",
        actor=req.actor,
        description=(
            f"Виконано аудит «{scan_data['target_os']}»: індекс захищеності "
            f"{scan_data['security_score']}% (PASS={scan_data['summary']['passed']}, "
            f"WARN={scan_data['summary']['warnings']}, FAIL={scan_data['summary']['failed']})."
        ),
    )
    scan_data["id"] = scan_id
    return scan_data


@app.get("/api/scans")
def api_list_scans() -> List[Dict[str, Any]]:
    return get_recent_scans(limit=15)


@app.get("/api/scans/{scan_id}")
def api_get_scan(scan_id: int) -> Dict[str, Any]:
    details = get_scan_details(scan_id)
    if not details:
        raise HTTPException(status_code=404, detail="Звіт сканування не знайдено")
    return details


@app.get("/api/compare")
def api_compare(scenario: str = "balanced") -> Dict[str, Any]:
    return evaluate_os_comparison(scenario)


@app.get("/api/access/presets")
def api_access_presets() -> List[Dict[str, Any]]:
    return PRESET_SCENARIOS


@app.post("/api/access/simulate")
def api_access_simulate(req: AccessSimRequest) -> Dict[str, Any]:
    payload = req.model_dump()
    result = simulate_access_request(payload)
    save_access_simulation(result)
    log_security_event(
        event_type="ACCESS_POLICY_SIM",
        severity="INFO",
        module="AccessPolicyModule",
        actor=req.actor,
        description=(
            f"Моделювання доступу ({req.subject_name} -> {req.operation} {req.object_path}): "
            f"Linux={result['linux_result']['decision']}, Windows={result['windows_result']['decision']}."
        ),
    )
    return result


@app.get("/api/fim/status")
def api_fim_status() -> Dict[str, Any]:
    return verify_integrity(actor="auditor", log_event=False)


@app.post("/api/fim/verify")
def api_fim_verify() -> Dict[str, Any]:
    return verify_integrity(actor="auditor", log_event=True)


@app.post("/api/fim/simulate-attack")
def api_fim_attack() -> Dict[str, Any]:
    return simulate_tampering_attack(actor="intruder_sim")


@app.post("/api/fim/restore")
def api_fim_restore() -> Dict[str, Any]:
    return ensure_clean_files_and_baseline(actor="admin")


@app.get("/api/events")
def api_events() -> List[Dict[str, Any]]:
    return get_security_events(limit=40)


app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")


@app.get("/", response_class=HTMLResponse)
def index_page() -> FileResponse:
    return FileResponse(str(FRONTEND_DIR / "index.html"))
