"""
Модуль моделювання політик розмежування доступу ядра ОС (AccessPolicyModule).
Здійснює паралельну формальну перевірку запиту суб'єкта (процесу/користувача)
до об'єкта (файлу/ресурсу) за алгоритмами двох операційних систем:
  1) ОС Linux: POSIX DAC (власник/група/інші, rwx) + SELinux MLS (модель Белла–ЛаПадули:
     правила Simple Security "no read up" та *-property "no write down").
  2) ОС Windows: Security Reference Monitor — NTFS DACL (Explicit Deny -> Explicit Allow)
     + Mandatory Integrity Control (модель цілісності Біба: політика No-Write-Up / No-Read-Down).
"""

from __future__ import annotations

from typing import Any, Dict, List

CLEARANCE_LEVELS = {
    "UNCLASSIFIED": 0,
    "CONFIDENTIAL": 1,
    "SECRET": 2,
    "TOP_SECRET": 3,
}

INTEGRITY_LEVELS = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "SYSTEM": 4,
}


def _check_posix_dac(
    subject_user: str,
    subject_groups: List[str],
    owner_user: str,
    owner_group: str,
    posix_mode: str,
    operation: str,
) -> Dict[str, Any]:
    """Перевірка дискреційних прав POSIX (наприклад, '0640' або '0755')."""
    mode_clean = posix_mode.strip().lstrip("0o")
    if len(mode_clean) == 4:
        mode_clean = mode_clean[1:]
    if len(mode_clean) != 3 or not mode_clean.isdigit():
        mode_clean = "640"

    u_bits, g_bits, o_bits = (int(c) for c in mode_clean)

    if subject_user == "root":
        return {
            "passed": True,
            "matched_class": "root (CAP_DAC_OVERRIDE)",
            "explanation": "Процес із UID=0 (root) обходить дискреційні обмеження POSIX DAC за наявності CAP_DAC_OVERRIDE.",
        }

    if subject_user == owner_user:
        eff_bits = u_bits
        matched = f"Власник об'єкта ({owner_user}), бітова маска={u_bits}"
    elif owner_group in subject_groups:
        eff_bits = g_bits
        matched = f"Група об'єкта ({owner_group}), бітова маска={g_bits}"
    else:
        eff_bits = o_bits
        matched = f"Інші користувачі (others), бітова маска={o_bits}"

    req_bit = {"READ": 4, "WRITE": 2, "EXECUTE": 1}.get(operation, 4)
    allowed = (eff_bits & req_bit) != 0

    return {
        "passed": allowed,
        "matched_class": matched,
        "explanation": (
            f"Категорія POSIX: {matched}. Потрібний біт операції {operation}={req_bit}: "
            f"{'ДОЗВОЛЕНО' if allowed else 'ЗАБОРОНЕНО (EACCES)'}."
        ),
    }


def _check_selinux_mls(
    subject_clearance: str,
    object_classification: str,
    operation: str,
    selinux_enforcing: bool,
) -> Dict[str, Any]:
    """Перевірка мандатної політики Белла–ЛаПадули (SELinux MLS)."""
    s_lvl = CLEARANCE_LEVELS.get(subject_clearance, 1)
    o_lvl = CLEARANCE_LEVELS.get(object_classification, 1)

    if not selinux_enforcing:
        return {
            "passed": True,
            "rule": "SELinux Permissive",
            "explanation": "SELinux перебуває у режимі Permissive — порушення лише реєструються в audit.log без блокування.",
        }

    if operation in ("READ", "EXECUTE"):
        # Simple Security Property (ss-property): No Read Up (s_lvl >= o_lvl)
        passed = s_lvl >= o_lvl
        return {
            "passed": passed,
            "rule": "No Read Up (Simple Security Property)",
            "explanation": (
                f"Мандатний рівень допуску суб'єкта ({subject_clearance}={s_lvl}) "
                f"{'>=' if passed else '<'} грифа об'єкта ({object_classification}={o_lvl}). "
                f"{'Читання дозволено.' if passed else 'БЛОКОВАНО SELinux: спроба читання об’єкта вищої секретності!'}"
            ),
        }
    else:
        # *-Property (Star Property): No Write Down (s_lvl <= o_lvl) для запобігання витоку таємниці
        passed = s_lvl <= o_lvl
        return {
            "passed": passed,
            "rule": "No Write Down (*-Property Белла–ЛаПадули)",
            "explanation": (
                f"Мандатний рівень суб'єкта ({subject_clearance}={s_lvl}) "
                f"{'<=' if passed else '>'} класифікації об'єкта ({object_classification}={o_lvl}). "
                f"{'Запис дозволено (витік інформації униз неможливий).' if passed else 'БЛОКОВАНО SELinux: заборона запису секретних даних у нетаємний файл (No Write Down)!'}"
            ),
        }


def _check_windows_srm(
    subject_user: str,
    subject_groups: List[str],
    subject_integrity: str,
    object_integrity: str,
    ntfs_allow_roles: List[str],
    ntfs_deny_roles: List[str],
    operation: str,
) -> Dict[str, Any]:
    """
    Перевірка монітора безпеки Windows NT (Security Reference Monitor):
    Етап 1: Mandatory Integrity Control (MIC) — передує перевірці DACL!
            Політика No-Write-Up (процес із нижчою цілісністю не може модифікувати об'єкт вищої цілісності).
    Етап 2: Перевірка списку NTFS DACL у канонічному порядку: Explicit Deny ACE -> Explicit Allow ACE -> Implicit Deny.
    """
    trace: List[str] = []
    s_int = INTEGRITY_LEVELS.get(subject_integrity, 2)
    o_int = INTEGRITY_LEVELS.get(object_integrity, 2)

    # Етап 1: MIC
    if operation in ("WRITE", "EXECUTE") and s_int < o_int:
        trace.append(
            f"[MIC FAIL] Рівень цілісності токена процесу ({subject_integrity}={s_int}) нижчий за мітку цілісності об'єкта ({object_integrity}={o_int}). Політика No-Write-Up блокує модифікацію навіть до аналізу DACL!"
        )
        return {
            "decision": "DENY",
            "mic_passed": False,
            "dacl_passed": False,
            "trace": trace,
        }
    trace.append(
        f"[MIC PASS] Рівень цілісності процесу ({subject_integrity}={s_int}) задовольняє політику Mandatory Integrity Control об'єкта ({object_integrity}={o_int})."
    )

    # Етап 2: NTFS DACL
    principals = set([subject_user] + subject_groups)
    denied_match = principals.intersection(set(ntfs_deny_roles))
    if denied_match:
        trace.append(
            f"[DACL EXPLICIT DENY] У списку NTFS DACL знайдено запис заборони (AccessDeniedAce) для SID групи/користувача: {', '.join(sorted(denied_match))}."
        )
        return {
            "decision": "DENY",
            "mic_passed": True,
            "dacl_passed": False,
            "trace": trace,
        }

    allowed_match = principals.intersection(set(ntfs_allow_roles))
    if allowed_match:
        trace.append(
            f"[DACL ALLOW] Знайдено дозвільний запис AccessAllowedAce у NTFS DACL для SID: {', '.join(sorted(allowed_match))} на операцію {operation}."
        )
        return {
            "decision": "ALLOW",
            "mic_passed": True,
            "dacl_passed": True,
            "trace": trace,
        }

    trace.append(
        "[DACL IMPLICIT DENY] Жоден запис ACE у списку DACL не надав дозволу для SIDів маркера доступу (неявна заборона за замовчуванням)."
    )
    return {
        "decision": "DENY",
        "mic_passed": True,
        "dacl_passed": False,
        "trace": trace,
    }


def simulate_access_request(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Виконує повне моделювання запиту доступу одночасно для ядер Linux та Windows."""
    subject_name = payload.get("subject_name", "auditor")
    subject_role = payload.get("subject_role", "sec_auditors")
    subject_clearance = payload.get("subject_clearance", "SECRET")
    subject_integrity = payload.get("subject_integrity", "MEDIUM")

    object_path = payload.get("object_path", "/etc/security/audit_keys.conf")
    owner_user = payload.get("owner_user", "root")
    owner_group = payload.get("owner_group", "sec_auditors")
    posix_mode = payload.get("posix_mode", "0640")
    object_classification = payload.get("object_classification", "SECRET")
    object_integrity = payload.get("object_integrity", "HIGH")

    ntfs_allow_roles = payload.get("ntfs_allow_roles", ["Administrators", "sec_auditors"])
    ntfs_deny_roles = payload.get("ntfs_deny_roles", ["Guests", "UntrustedContractor"])
    selinux_enforcing = bool(payload.get("selinux_enforcing", True))
    operation = payload.get("operation", "READ").upper()

    subject_groups = [subject_role, "AuthenticatedUsers"]
    if subject_name == "root":
        subject_groups.append("Administrators")

    # Перевірка Linux (DAC POSIX AND MAC SELinux)
    dac_res = _check_posix_dac(
        subject_user=subject_name,
        subject_groups=subject_groups,
        owner_user=owner_user,
        owner_group=owner_group,
        posix_mode=posix_mode,
        operation=operation,
    )
    mac_res = _check_selinux_mls(
        subject_clearance=subject_clearance,
        object_classification=object_classification,
        operation=operation,
        selinux_enforcing=selinux_enforcing,
    )
    linux_allowed = dac_res["passed"] and mac_res["passed"]
    linux_trace = [
        f"[Етап 1 — POSIX DAC] {dac_res['explanation']}",
        f"[Етап 2 — LSM SELinux ({mac_res['rule']})] {mac_res['explanation']}"
        if dac_res["passed"]
        else "[Етап 2 — LSM SELinux] Не викликається, оскільки запит уже відхилено на рівні дискреційного контролю POSIX DAC.",
    ]

    # Перевірка Windows (MIC + NTFS DACL)
    win_res = _check_windows_srm(
        subject_user=subject_name,
        subject_groups=subject_groups,
        subject_integrity=subject_integrity,
        object_integrity=object_integrity,
        ntfs_allow_roles=ntfs_allow_roles,
        ntfs_deny_roles=ntfs_deny_roles,
        operation=operation,
    )

    return {
        "subject_name": subject_name,
        "subject_role": subject_role,
        "subject_clearance": subject_clearance,
        "subject_integrity": subject_integrity,
        "object_path": object_path,
        "object_classification": object_classification,
        "object_integrity": object_integrity,
        "posix_mode": posix_mode,
        "operation": operation,
        "linux_result": {
            "decision": "ALLOW" if linux_allowed else "DENY",
            "dac_passed": dac_res["passed"],
            "mac_passed": mac_res["passed"],
            "trace": linux_trace,
        },
        "windows_result": win_res,
    }


PRESET_SCENARIOS: List[Dict[str, Any]] = [
    {
        "id": "confidential_read_allowed",
        "title": "Легітимне читання конфігурації аудитором безпеки",
        "description": "Аудитор групи sec_auditors із допуском SECRET читає файл із грифом SECRET та правами 0640.",
        "payload": {
            "subject_name": "auditor",
            "subject_role": "sec_auditors",
            "subject_clearance": "SECRET",
            "subject_integrity": "HIGH",
            "object_path": "/etc/security/audit_policy.conf",
            "owner_user": "root",
            "owner_group": "sec_auditors",
            "posix_mode": "0640",
            "object_classification": "SECRET",
            "object_integrity": "HIGH",
            "ntfs_allow_roles": ["Administrators", "sec_auditors"],
            "ntfs_deny_roles": ["Guests"],
            "selinux_enforcing": True,
            "operation": "READ",
        },
    },
    {
        "id": "bell_lapadula_leak_block",
        "title": "Блокування витоку таємниці (SELinux No-Write-Down vs Windows)",
        "description": "Процес із допуском TOP_SECRET намагається записати дані у публічний файл UNCLASSIFIED (права 0666): Windows дозволяє за DACL, а Linux SELinux блокує витік!",
        "payload": {
            "subject_name": "analyst",
            "subject_role": "sec_auditors",
            "subject_clearance": "TOP_SECRET",
            "subject_integrity": "HIGH",
            "object_path": "/var/www/public/export_report.txt",
            "owner_user": "analyst",
            "owner_group": "sec_auditors",
            "posix_mode": "0666",
            "object_classification": "UNCLASSIFIED",
            "object_integrity": "MEDIUM",
            "ntfs_allow_roles": ["AuthenticatedUsers", "sec_auditors"],
            "ntfs_deny_roles": ["Guests"],
            "selinux_enforcing": True,
            "operation": "WRITE",
        },
    },
    {
        "id": "windows_mic_low_integrity_block",
        "title": "Захист від браузерного експлойта (Windows MIC No-Write-Up)",
        "description": "Скомпрометований процес браузера (Low Integrity) від імені власника намагається змінити конфігураційний файл (High Integrity).",
        "payload": {
            "subject_name": "developer",
            "subject_role": "AuthenticatedUsers",
            "subject_clearance": "CONFIDENTIAL",
            "subject_integrity": "LOW",
            "object_path": "C:\\Users\\developer\\AppData\\SystemGuard.cfg",
            "owner_user": "developer",
            "owner_group": "AuthenticatedUsers",
            "posix_mode": "0644",
            "object_classification": "CONFIDENTIAL",
            "object_integrity": "HIGH",
            "ntfs_allow_roles": ["AuthenticatedUsers", "developer"],
            "ntfs_deny_roles": ["Guests"],
            "selinux_enforcing": False,
            "operation": "WRITE",
        },
    },
    {
        "id": "explicit_deny_override",
        "title": "Пріоритет явної заборони у Windows NTFS DACL (Explicit Deny)",
        "description": "Користувач входить одночасно до дозволеної групи sec_auditors та заблокованої групи UntrustedContractor.",
        "payload": {
            "subject_name": "UntrustedContractor",
            "subject_role": "sec_auditors",
            "subject_clearance": "SECRET",
            "subject_integrity": "HIGH",
            "object_path": "/srv/vault/keys_master.pem",
            "owner_user": "root",
            "owner_group": "sec_auditors",
            "posix_mode": "0640",
            "object_classification": "SECRET",
            "object_integrity": "HIGH",
            "ntfs_allow_roles": ["sec_auditors"],
            "ntfs_deny_roles": ["UntrustedContractor"],
            "selinux_enforcing": True,
            "operation": "READ",
        },
    },
]
