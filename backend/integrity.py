"""
Модуль криптографічного контролю цілісності системних файлів (IntegrityModule / FIM).
Реалізує еталонне зняття криптографічних дайджестів SHA-256 та кодів автентифікації
повідомлень HMAC-SHA256 разом із метаданими прав доступу для критичних конфігурацій ОС.
Дозволяє у реальному часі виявляти несанкціоновану модифікацію вмісту, підміну прав
доступу (chmod) або видалення файлів під час демонстрації атаки.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import stat
from pathlib import Path
from typing import Any, Dict, List

from .database import BASE_DIR, get_connection, log_security_event, utc_now_iso

MONITORED_DIR = BASE_DIR / "monitored_configs"
HMAC_SECRET_KEY = b"OSecureAudit-LNU-2026-HMAC-MasterKey-v1"

DEFAULT_CONFIG_FILES: Dict[str, Dict[str, Any]] = {
    "sshd_config": {
        "subsystem": "Linux OpenSSH Daemon",
        "mode": 0o600,
        "content": (
            "# Конфігурація захищеного доступу OpenSSH (CIS Benchmark)\n"
            "Port 22\n"
            "Protocol 2\n"
            "PermitRootLogin no\n"
            "PasswordAuthentication no\n"
            "PubkeyAuthentication yes\n"
            "MaxAuthTries 3\n"
            "ClientAliveInterval 300\n"
        ),
    },
    "sudoers_security.conf": {
        "subsystem": "Linux Привілейоване виконання (sudo)",
        "mode": 0o440,
        "content": (
            "# Політика делегування прав адміністратора\n"
            "Defaults use_pty\n"
            "Defaults logfile=\"/var/log/sudo.log\"\n"
            "Defaults passwd_tries=3\n"
            "%sec_auditors ALL=(ALL) NOPASSWD: /usr/sbin/auditctl -l\n"
        ),
    },
    "sysctl_hardening.conf": {
        "subsystem": "Ядро Linux (параметри безпеки sysctl)",
        "mode": 0o644,
        "content": (
            "# Захист пам'яті ядра та мережевого стека\n"
            "kernel.randomize_va_space = 2\n"
            "kernel.kptr_restrict = 2\n"
            "kernel.dmesg_restrict = 1\n"
            "fs.suid_dumpable = 0\n"
            "net.ipv4.tcp_syncookies = 1\n"
        ),
    },
    "pam_common_auth.conf": {
        "subsystem": "Підсистема автентифікації Linux PAM",
        "mode": 0o644,
        "content": (
            "# Політика блокування облікових записів та складності паролів\n"
            "auth required pam_faillock.so preauth silent deny=5 unlock_time=900\n"
            "auth [success=1 default=ignore] pam_unix.so nullok_secure sha512\n"
            "password requisite pam_pwquality.so retry=3 minlen=14 dcredit=-1 ucredit=-1\n"
        ),
    },
    "win_secpol_baseline.inf": {
        "subsystem": "Шаблон локальної політики безпеки Windows NT",
        "mode": 0o640,
        "content": (
            "[Unicode]\n"
            "Unicode=yes\n"
            "[System Access]\n"
            "MinimumPasswordLength = 14\n"
            "PasswordComplexity = 1\n"
            "LockoutBadCount = 5\n"
            "[Registry Values]\n"
            "MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\EnableLUA=4,1\n"
        ),
    },
}


def _compute_digests(file_path: Path) -> Dict[str, Any]:
    raw = file_path.read_bytes()
    sha256_hex = hashlib.sha256(raw).hexdigest()
    st = file_path.stat()
    octal_mode = oct(stat.S_IMODE(st.st_mode)).replace("0o", "0")
    # HMAC підписує одночасно і вміст файлу, і його права доступу!
    mac = hmac.new(HMAC_SECRET_KEY, raw + f"|{octal_mode}".encode("utf-8"), hashlib.sha256).hexdigest()
    return {
        "sha256": sha256_hex,
        "hmac": mac,
        "permissions_octal": octal_mode,
        "file_size": st.st_size,
    }


def ensure_clean_files_and_baseline(actor: str = "system") -> Dict[str, Any]:
    """Створює (або відновлює) еталонні конфігураційні файли та фіксує їх SHA-256/HMAC у БД."""
    MONITORED_DIR.mkdir(parents=True, exist_ok=True)
    conn = get_connection()
    now = utc_now_iso()

    for fname, spec in DEFAULT_CONFIG_FILES.items():
        fpath = MONITORED_DIR / fname
        if fpath.exists():
            os.chmod(fpath, 0o600)
        fpath.write_text(spec["content"], encoding="utf-8")
        os.chmod(fpath, spec["mode"])
        dig = _compute_digests(fpath)

        conn.execute(
            """
            INSERT INTO fim_baselines (
                file_path, relative_name, os_subsystem,
                sha256_hash, hmac_signature, permissions_octal, file_size, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(file_path) DO UPDATE SET
                sha256_hash=excluded.sha256_hash,
                hmac_signature=excluded.hmac_signature,
                permissions_octal=excluded.permissions_octal,
                file_size=excluded.file_size,
                updated_at=excluded.updated_at
            """,
            (
                str(fpath),
                fname,
                spec["subsystem"],
                dig["sha256"],
                dig["hmac"],
                dig["permissions_octal"],
                dig["file_size"],
                now,
            ),
        )

    conn.commit()
    conn.close()
    log_security_event(
        event_type="FIM_BASELINE_CREATED",
        severity="INFO",
        module="IntegrityModule",
        actor=actor,
        description=f"Сформовано криптографічний еталон SHA-256/HMAC для {len(DEFAULT_CONFIG_FILES)} критичних файлів конфігурації ОС.",
    )
    return verify_integrity(actor=actor, log_event=False)


def verify_integrity(actor: str = "admin", log_event: bool = True) -> Dict[str, Any]:
    """Перевіряє поточні SHA-256, HMAC та права доступу всіх контрольованих файлів."""
    conn = get_connection()
    rows = conn.execute("SELECT * FROM fim_baselines ORDER BY id ASC").fetchall()
    conn.close()

    if not rows:
        return ensure_clean_files_and_baseline(actor="system")

    results: List[Dict[str, Any]] = []
    compromised_count = 0

    for row in rows:
        fpath = Path(row["file_path"])
        if not fpath.exists():
            compromised_count += 1
            results.append(
                {
                    "relative_name": row["relative_name"],
                    "os_subsystem": row["os_subsystem"],
                    "status": "MISSING",
                    "baseline_sha256": row["sha256_hash"],
                    "current_sha256": "ФАЙЛ ВИДАЛЕНО",
                    "baseline_mode": row["permissions_octal"],
                    "current_mode": "—",
                    "details": "КРИТИЧНИЙ ІНЦИДЕНТ: Контрольований системний файл несанкціоновано видалено!",
                }
            )
            continue

        cur_dig = _compute_digests(fpath)
        hash_ok = hmac.compare_digest(cur_dig["sha256"], row["sha256_hash"])
        mode_ok = cur_dig["permissions_octal"] == row["permissions_octal"]
        hmac_ok = hmac.compare_digest(cur_dig["hmac"], row["hmac_signature"])

        if hash_ok and mode_ok and hmac_ok:
            status = "INTACT"
            details = "Цілісність підтверджено (SHA-256, HMAC та права доступу збігаються з еталоном)."
        elif not hash_ok:
            compromised_count += 1
            status = "MODIFIED"
            details = (
                "ВИЯВЛЕНО ПІДМІНУ ВМІСТУ: Поточний дайджест SHA-256 не збігається з еталоном!"
                + ("" if mode_ok else f" Також змінено права з {row['permissions_octal']} на {cur_dig['permissions_octal']}!")
            )
        else:
            compromised_count += 1
            status = "PERM_CHANGED"
            details = f"ПОРУШЕННЯ DAC: Несанкціонована зміна прав доступу з {row['permissions_octal']} на {cur_dig['permissions_octal']}!"

        results.append(
            {
                "relative_name": row["relative_name"],
                "os_subsystem": row["os_subsystem"],
                "status": status,
                "baseline_sha256": row["sha256_hash"],
                "current_sha256": cur_dig["sha256"],
                "baseline_mode": row["permissions_octal"],
                "current_mode": cur_dig["permissions_octal"],
                "file_size": cur_dig["file_size"],
                "details": details,
            }
        )

    if log_event:
        log_security_event(
            event_type="FIM_VERIFICATION",
            severity="CRITICAL" if compromised_count > 0 else "INFO",
            module="IntegrityModule",
            actor=actor,
            description=(
                f"Перевірка цілісності FIM завершена: компрометовано {compromised_count} із {len(results)} файлів."
                if compromised_count > 0
                else f"Перевірка цілісності FIM успішна: усі {len(results)} системні файли незмінні."
            ),
        )

    return {
        "checked_at": utc_now_iso(),
        "total_files": len(results),
        "intact_files": len(results) - compromised_count,
        "compromised_files": compromised_count,
        "overall_status": "COMPROMISED" if compromised_count > 0 else "SECURE",
        "files": results,
    }


def simulate_tampering_attack(actor: str = "demo_attacker") -> Dict[str, Any]:
    """
    Навчальна імітація атаки підвищення привілеїв та бекдору для живої демонстрації:
      1) Додає 'PermitRootLogin yes' у sshd_config (порушення SHA-256).
      2) Змінює права доступу sudoers_security.conf із 0440 на 0666 (world-writable).
    """
    MONITORED_DIR.mkdir(parents=True, exist_ok=True)
    sshd = MONITORED_DIR / "sshd_config"
    sudoers = MONITORED_DIR / "sudoers_security.conf"

    if sshd.exists():
        content = sshd.read_text(encoding="utf-8")
        if "PermitRootLogin yes # BACKDOOR" not in content:
            content = content.replace("PermitRootLogin no", "PermitRootLogin yes # BACKDOOR")
            sshd.write_text(content, encoding="utf-8")

    if sudoers.exists():
        os.chmod(sudoers, 0o666)

    log_security_event(
        event_type="INTRUSION_SIMULATION",
        severity="CRITICAL",
        module="IntegrityModule",
        actor=actor,
        description="Змодельовано атаку: модифіковано sshd_config (PermitRootLogin yes) та розширено права sudoers_security.conf до 0666!",
    )
    return verify_integrity(actor=actor, log_event=True)
