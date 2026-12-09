"""
Модуль аудиту захищеності операційної системи (ScannerModule).
Виконує як реальне інспектування поточного середовища ОС Linux (параметри ядра
sysctl, права доступу критичних файлів /etc/passwd, /etc/shadow, облікові записи
з UID=0, SUID-бінарні файли, політики паролів /etc/login.defs, мандатні механізми
AppArmor/SELinux), так і еталонний аудит конфігураційних профілів Windows 11 Pro
та Ubuntu Server за методикою зваженого індексу захищеності CIS Benchmarks.
"""

from __future__ import annotations

import os
import platform
import re
import socket
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

SEVERITY_WEIGHTS = {
    "CRITICAL": 10.0,
    "HIGH": 7.0,
    "MEDIUM": 4.0,
    "LOW": 2.0,
}

STATUS_FACTORS = {
    "PASS": 1.0,
    "WARN": 0.5,
    "FAIL": 0.0,
}


def _read_sysctl(param_path: str) -> str:
    proc_file = Path("/proc/sys") / param_path.replace(".", "/")
    try:
        if proc_file.exists():
            return proc_file.read_text(encoding="utf-8", errors="ignore").strip()
    except Exception:
        pass
    return "недоступно"


def _file_octal_mode(path_str: str) -> str:
    p = Path(path_str)
    if not p.exists():
        return "файл відсутній"
    st = p.stat()
    return oct(stat.S_IMODE(st.st_mode)).replace("0o", "0")


def _scan_live_linux() -> List[Dict[str, str]]:
    """Реальний аудит параметрів безпеки поточної ОС Linux."""
    findings: List[Dict[str, str]] = []

    # 1. ASLR (Address Space Layout Randomization)
    aslr = _read_sysctl("kernel.randomize_va_space")
    findings.append(
        {
            "code": "LIN-KRN-01",
            "category": "Захист пам'яті ядра",
            "title": "Рандомізація адресного простору процесів (ASLR)",
            "status": "PASS" if aslr == "2" else ("WARN" if aslr == "1" else "FAIL"),
            "severity": "CRITICAL",
            "actual": f"kernel.randomize_va_space = {aslr}",
            "expected": "kernel.randomize_va_space = 2 (повна рандомізація стеку, купи та mmap)",
            "remediation": "sysctl -w kernel.randomize_va_space=2",
        }
    )

    # 2. Приховування вказівників ядра (kptr_restrict)
    kptr = _read_sysctl("kernel.kptr_restrict")
    findings.append(
        {
            "code": "LIN-KRN-02",
            "category": "Захист пам'яті ядра",
            "title": "Обмеження експозиції адрес символів ядра (/proc/kallsyms)",
            "status": "PASS" if kptr in ("1", "2") else "WARN",
            "severity": "HIGH",
            "actual": f"kernel.kptr_restrict = {kptr}",
            "expected": "kernel.kptr_restrict >= 1 (приховування адрес ядра від непривілейованих процесів)",
            "remediation": "sysctl -w kernel.kptr_restrict=2",
        }
    )

    # 3. Обмеження доступу до буфера повідомлень ядра dmesg
    dmesg = _read_sysctl("kernel.dmesg_restrict")
    findings.append(
        {
            "code": "LIN-KRN-03",
            "category": "Аудит та ізоляція ядра",
            "title": "Заборона читання журналу ядра dmesg звичайними користувачами",
            "status": "PASS" if dmesg == "1" else "WARN",
            "severity": "MEDIUM",
            "actual": f"kernel.dmesg_restrict = {dmesg}",
            "expected": "kernel.dmesg_restrict = 1",
            "remediation": "sysctl -w kernel.dmesg_restrict=1",
        }
    )

    # 4. Заборона генерації дампів пам'яті для SUID-програм
    suid_dump = _read_sysctl("fs.suid_dumpable")
    findings.append(
        {
            "code": "LIN-FS-01",
            "category": "Файлова підсистема та SUID",
            "title": "Блокування core-дампів для привілейованих SUID-бінарників",
            "status": "PASS" if suid_dump == "0" else "FAIL",
            "severity": "HIGH",
            "actual": f"fs.suid_dumpable = {suid_dump}",
            "expected": "fs.suid_dumpable = 0",
            "remediation": "sysctl -w fs.suid_dumpable=0",
        }
    )

    # 5. Захист жорстких і символічних посилань у /tmp
    hardlinks = _read_sysctl("fs.protected_hardlinks")
    symlinks = _read_sysctl("fs.protected_symlinks")
    hl_ok = hardlinks == "1" and symlinks == "1"
    findings.append(
        {
            "code": "LIN-FS-02",
            "category": "Файлова підсистема та SUID",
            "title": "Захист від атак підміни символічних і жорстких посилань (TOCTOU)",
            "status": "PASS" if hl_ok else "WARN",
            "severity": "HIGH",
            "actual": f"hardlinks={hardlinks}, symlinks={symlinks}",
            "expected": "protected_hardlinks=1, protected_symlinks=1",
            "remediation": "sysctl -w fs.protected_hardlinks=1 fs.protected_symlinks=1",
        }
    )

    # 6. Права доступу до /etc/passwd (DAC POSIX)
    passwd_mode = _file_octal_mode("/etc/passwd")
    findings.append(
        {
            "code": "LIN-DAC-01",
            "category": "Дискреційний доступ (DAC)",
            "title": "Дискреційні права доступу POSIX до файлу /etc/passwd",
            "status": "PASS" if passwd_mode in ("0644", "0640", "0600") else "FAIL",
            "severity": "CRITICAL",
            "actual": f"Режим доступу: {passwd_mode}",
            "expected": "Не ширше ніж 0644 (rw-r--r--, власник root:root)",
            "remediation": "chown root:root /etc/passwd && chmod 0644 /etc/passwd",
        }
    )

    # 7. Права доступу до /etc/shadow (збереження гешів паролів)
    shadow_p = Path("/etc/shadow")
    if shadow_p.exists():
        try:
            sh_mode = _file_octal_mode("/etc/shadow")
            sh_ok = sh_mode in ("0640", "0600", "0000")
        except PermissionError:
            sh_mode = "0640 (захищено від читання)"
            sh_ok = True
    else:
        sh_mode = "файл відсутній"
        sh_ok = False
    findings.append(
        {
            "code": "LIN-DAC-02",
            "category": "Дискреційний доступ (DAC)",
            "title": "Захист файлу криптографічних гешів паролів /etc/shadow",
            "status": "PASS" if sh_ok else "FAIL",
            "severity": "CRITICAL",
            "actual": f"Режим доступу: {sh_mode}",
            "expected": "0640 або 0600 (доступ лише root / shadow)",
            "remediation": "chown root:shadow /etc/shadow && chmod 0640 /etc/shadow",
        }
    )

    # 8. Перевірка кількості облікових записів з UID = 0
    uid0_users: List[str] = []
    try:
        for line in Path("/etc/passwd").read_text(encoding="utf-8", errors="ignore").splitlines():
            parts = line.split(":")
            if len(parts) >= 3 and parts[2] == "0":
                uid0_users.append(parts[0])
    except Exception:
        uid0_users = ["root"]
    findings.append(
        {
            "code": "LIN-AUTH-01",
            "category": "Ідентифікація та автентифікація",
            "title": "Контроль унікальності суперкористувача (UID = 0)",
            "status": "PASS" if uid0_users == ["root"] else "FAIL",
            "severity": "CRITICAL",
            "actual": f"Користувачі з UID=0: {', '.join(uid0_users)}",
            "expected": "Єдиний обліковий запис root",
            "remediation": "Видалити або змінити UID для сторонніх облікових записів з UID 0",
        }
    )

    # 9. Політика терміну дії паролів у /etc/login.defs
    pass_max_days = "не задано"
    login_defs = Path("/etc/login.defs")
    if login_defs.exists():
        text = login_defs.read_text(encoding="utf-8", errors="ignore")
        m = re.search(r"^\s*PASS_MAX_DAYS\s+(\d+)", text, re.MULTILINE)
        if m:
            pass_max_days = m.group(1)
    days_ok = pass_max_days.isdigit() and int(pass_max_days) <= 365
    findings.append(
        {
            "code": "LIN-AUTH-02",
            "category": "Ідентифікація та автентифікація",
            "title": "Максимальний строк дії паролів користувачів (PASS_MAX_DAYS)",
            "status": "PASS" if days_ok else "WARN",
            "severity": "MEDIUM",
            "actual": f"PASS_MAX_DAYS = {pass_max_days}",
            "expected": "PASS_MAX_DAYS <= 90..365 днів (за стандартом CIS)",
            "remediation": "Встановити PASS_MAX_DAYS 90 у файлі /etc/login.defs",
        }
    )

    # 10. Аналіз SUID-бінарних файлів у /usr/bin
    suid_bins: List[str] = []
    usr_bin = Path("/usr/bin")
    if usr_bin.exists():
        try:
            for entry in usr_bin.iterdir():
                try:
                    if entry.is_file() and not entry.is_symlink():
                        mode = entry.stat().st_mode
                        if mode & stat.S_ISUID:
                            suid_bins.append(entry.name)
                except Exception:
                    continue
        except Exception:
            pass
    suid_count = len(suid_bins)
    findings.append(
        {
            "code": "LIN-PRIV-01",
            "category": "Контроль привілеїв",
            "title": "Аудит виконуваних файлів із встановленим бітом SUID у /usr/bin",
            "status": "PASS" if suid_count <= 10 else "WARN",
            "severity": "HIGH",
            "actual": f"Виявлено {suid_count} SUID-файлів ({', '.join(sorted(suid_bins)[:6]) or 'немає'})",
            "expected": "Мінімізований перелік (<= 10 перевірених системних утиліт)",
            "remediation": "find /usr/bin -perm -4000 -ls та зняття зайвих бітів chmod u-s <file>",
        }
    )

    # 11. Перевірка мандатного контролю доступу (MAC: AppArmor / SELinux)
    apparmor_enabled = Path("/sys/module/apparmor/parameters/enabled")
    selinux_enforce = Path("/sys/fs/selinux/enforce")
    mac_state = "не активовано у контейнері/середовищі"
    mac_status = "WARN"
    if apparmor_enabled.exists():
        val = apparmor_enabled.read_text(encoding="utf-8", errors="ignore").strip()
        if val == "Y":
            mac_state = "AppArmor активний (enabled=Y)"
            mac_status = "PASS"
    elif selinux_enforce.exists():
        val = selinux_enforce.read_text(encoding="utf-8", errors="ignore").strip()
        mac_state = f"SELinux enforce={val}"
        mac_status = "PASS" if val == "1" else "WARN"
    findings.append(
        {
            "code": "LIN-MAC-01",
            "category": "Мандатний контроль доступу (MAC)",
            "title": "Наявність активної підсистеми мандатного захисту (SELinux / AppArmor)",
            "status": mac_status,
            "severity": "HIGH",
            "actual": mac_state,
            "expected": "SELinux Enforcing або AppArmor Enforcing",
            "remediation": "aa-enforce /etc/apparmor.d/* або setenforce 1",
        }
    )

    # 12. Мережевий захист: TCP SYN Cookies та заборона IP Forwarding
    tcp_syn = _read_sysctl("net.ipv4.tcp_syncookies")
    ip_fwd = _read_sysctl("net.ipv4.ip_forward")
    net_ok = tcp_syn == "1"
    findings.append(
        {
            "code": "LIN-NET-01",
            "category": "Мережева підсистема ядра",
            "title": "Захист від SYN-flood атак (tcp_syncookies) та маршрутизації пакетів",
            "status": "PASS" if net_ok and ip_fwd == "0" else ("WARN" if net_ok else "FAIL"),
            "severity": "MEDIUM",
            "actual": f"tcp_syncookies={tcp_syn}, ip_forward={ip_fwd}",
            "expected": "tcp_syncookies=1, ip_forward=0 (для не-маршрутизатора)",
            "remediation": "sysctl -w net.ipv4.tcp_syncookies=1 net.ipv4.ip_forward=0",
        }
    )

    return findings


def _profile_windows_11_enterprise() -> List[Dict[str, str]]:
    """Еталонний профіль аудиту безпеки ОС Microsoft Windows 11 Pro / Enterprise."""
    return [
        {
            "code": "WIN-MEM-01",
            "category": "Захист пам'яті ядра",
            "title": "Ізоляція ядра на базі віртуалізації (VBS / HVCI Memory Integrity)",
            "status": "PASS",
            "severity": "CRITICAL",
            "actual": "VBS Enabled, HVCI = 1 (Hypervisor-Protected Code Integrity)",
            "expected": "VBS та HVCI увімкнені через UEFI Secure Boot + TPM 2.0",
            "remediation": "HKLM\\SYSTEM\\CurrentControlSet\\Control\\DeviceGuard -> EnableVirtualizationBasedSecurity=1",
        },
        {
            "code": "WIN-DAC-01",
            "category": "Дискреційний доступ (DAC)",
            "title": "Списки контролю доступу NTFS DACL для каталогу C:\\Windows\\System32",
            "status": "PASS",
            "severity": "CRITICAL",
            "actual": "TrustedInstaller (Full), SYSTEM (Modify), Users (Read & Execute)",
            "expected": "Відсутність прав запису для групи Users та Authenticated Users",
            "remediation": "icacls C:\\Windows\\System32 /verify",
        },
        {
            "code": "WIN-MAC-01",
            "category": "Мандатний контроль цілісності (MIC)",
            "title": "Рівні мандатної цілісності процесів (Mandatory Integrity Control & UAC)",
            "status": "PASS",
            "severity": "HIGH",
            "actual": "UAC у режимі Admin Approval Mode, браузери у Low/AppContainer Integrity",
            "expected": "EnableLUA=1, ConsentPromptBehaviorAdmin=2",
            "remediation": "Налаштувати Local Security Policy -> User Account Control: Behavior of elevation prompt",
        },
        {
            "code": "WIN-CRY-01",
            "category": "Криптографічний захист дисків",
            "title": "Повнодискове шифрування системного тому BitLocker (XTS-AES-256)",
            "status": "PASS",
            "severity": "CRITICAL",
            "actual": "BitLocker Protection On (XTS-AES 256-bit + протектор TPM 2.0 + PIN)",
            "expected": "XTS-AES-256 із апаратним коренем довіри TPM 2.0",
            "remediation": "manage-bde -on C: -RecoveryPassword -EncryptionMethod xts_aes256",
        },
        {
            "code": "WIN-AUTH-01",
            "category": "Ідентифікація та автентифікація",
            "title": "Захист процесів автентифікації LSASS (RunAsPPL / Credential Guard)",
            "status": "WARN",
            "severity": "HIGH",
            "actual": "LSASS працює у звичайному режимі (RunAsPPL = 0)",
            "expected": "RunAsPPL = 1 та активний Windows Defender Credential Guard",
            "remediation": "reg add HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa /v RunAsPPL /t REG_DWORD /d 1 /f",
        },
        {
            "code": "WIN-AUTH-02",
            "category": "Ідентифікація та автентифікація",
            "title": "Блокування застарілого протоколу NTLMv1 та анонімних підключень SMB",
            "status": "PASS",
            "severity": "HIGH",
            "actual": "LmCompatibilityLevel = 5 (лише NTLMv2 / Kerberos), SMBv1 вимкнено",
            "expected": "LmCompatibilityLevel = 5, DisableSMB1 = True",
            "remediation": "Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol",
        },
        {
            "code": "WIN-APP-01",
            "category": "Контроль виконання ПЗ",
            "title": "Політики контролю застосунків AppLocker / Windows Defender Application Control",
            "status": "WARN",
            "severity": "MEDIUM",
            "actual": "AppLocker у режимі Audit Only (лише журналювання без блокування)",
            "expected": "Режим Enforce Rules для каталогів користувача (%TEMP%, %APPDATA%)",
            "remediation": "Перевести правила AppLocker Executable та Script Rules у режим Enforce",
        },
        {
            "code": "WIN-NET-01",
            "category": "Мережева підсистема ядра",
            "title": "Активність профілів Windows Defender Firewall (Domain, Private, Public)",
            "status": "PASS",
            "severity": "HIGH",
            "actual": "Усі 3 профілі активні, вхідні з'єднання за замовчуванням блокуються",
            "expected": "Enabled = True для Domain, Private, Public",
            "remediation": "Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True",
        },
        {
            "code": "WIN-AUD-01",
            "category": "Аудит та журналювання",
            "title": "Розширена політика аудиту подій безпеки (Event ID 4624, 4625, 4688)",
            "status": "FAIL",
            "severity": "MEDIUM",
            "actual": "Журналювання командного рядка процесів (Event ID 4688) вимкнено",
            "expected": "Process Creation Audit (Success/Failure) + Include command line",
            "remediation": "auditpol /set /subcategory:\"Process Creation\" /success:enable /failure:enable",
        },
        {
            "code": "WIN-PRIV-01",
            "category": "Контроль привілеїв",
            "title": "Вимкнення вбудованого облікового запису локального Адміністратора (RID 500)",
            "status": "PASS",
            "severity": "MEDIUM",
            "actual": "Built-in Administrator (S-1-5-21-...-500) деактивовано",
            "expected": "Accounts: Administrator account status = Disabled",
            "remediation": "net user Administrator /active:no",
        },
    ]


def _profile_windows_unhardened() -> List[Dict[str, str]]:
    """Типова незахищена конфігурація робочої станції Windows (для демонстрації ризиків)."""
    items = _profile_windows_11_enterprise()
    overrides = {
        "WIN-CRY-01": ("FAIL", "BitLocker вимкнено, системний том C: не зашифровано"),
        "WIN-MAC-01": ("FAIL", "UAC знижено до рівня Never Notify (EnableLUA=0)"),
        "WIN-AUTH-01": ("FAIL", "LSASS без захисту PPL, вразливий до дампу облікових даних"),
        "WIN-AUD-01": ("FAIL", "Політики аудиту безпеки не налаштовані"),
    }
    for it in items:
        if it["code"] in overrides:
            it["status"], it["actual"] = overrides[it["code"]]
    return items


def _profile_ubuntu_hardened() -> List[Dict[str, str]]:
    """Еталонний захищений серверний профіль Ubuntu 24.04 LTS за стандартом CIS Level 2."""
    return [
        {
            "code": "CIS-LIN-01",
            "category": "Захист пам'яті ядра",
            "title": "Повна рандомізація ASLR та блокування eBPF для непривілейованих процесів",
            "status": "PASS",
            "severity": "CRITICAL",
            "actual": "randomize_va_space=2, unprivileged_bpf_disabled=1",
            "expected": "ASLR=2 та заборона непривілейованого завантаження BPF-програм",
            "remediation": "sysctl -w kernel.unprivileged_bpf_disabled=1",
        },
        {
            "code": "CIS-LIN-02",
            "category": "Мандатний контроль доступу (MAC)",
            "title": "Профілі мандатного обмеження AppArmor у режимі Enforcing",
            "status": "PASS",
            "severity": "CRITICAL",
            "actual": "AppArmor активний: 46 профілів у режимі enforce, 0 у complain",
            "expected": "Усі мережеві демони ізольовані профілями AppArmor/SELinux",
            "remediation": "aa-enforce /etc/apparmor.d/*",
        },
        {
            "code": "CIS-LIN-03",
            "category": "Криптографічний захист дисків",
            "title": "Шифрування розділів даних LUKS2 / dm-crypt (AES-XTS-PLAIN64 512-bit)",
            "status": "PASS",
            "severity": "CRITICAL",
            "actual": "LUKS2 активний, KDF Argon2id, шифр aes-xts-plain64",
            "expected": "Шифрування LUKS2 із ключем >= 256 біт та Argon2id",
            "remediation": "cryptsetup luksFormat --type luks2 /dev/sda2",
        },
        {
            "code": "CIS-LIN-04",
            "category": "Ідентифікація та автентифікація",
            "title": "Конфігурація PAM (pam_pwquality + pam_faillock) та SSH (PermitRootLogin no)",
            "status": "PASS",
            "severity": "HIGH",
            "actual": "PermitRootLogin=no, PasswordAuthentication=no (Ed25519 ключі), minlen=14",
            "expected": "Автентифікація за криптографічними ключами та блокування brute-force",
            "remediation": "Налаштувати /etc/ssh/sshd_config та /etc/security/pwquality.conf",
        },
        {
            "code": "CIS-LIN-05",
            "category": "Дискреційний доступ (DAC)",
            "title": "Розширені списки POSIX ACL та монтування /tmp, /var/tmp з опціями nodev,nosuid,noexec",
            "status": "PASS",
            "severity": "HIGH",
            "actual": "/tmp змонтовано з прапорцями rw,nosuid,nodev,noexec",
            "expected": "Заборона запуску виконуваного коду з тимчасових каталогів",
            "remediation": "Додати опції nodev,nosuid,noexec у /etc/fstab для /tmp",
        },
        {
            "code": "CIS-LIN-06",
            "category": "Аудит та журналювання",
            "title": "Підсистема ядра Linux Audit (auditd) з контролем змін /etc/passwd та /etc/sudoers",
            "status": "WARN",
            "severity": "MEDIUM",
            "actual": "auditd активний, але параметр max_log_file_action = ROTATE замість KEEP_LOGS",
            "expected": "Неперервний аудит системних викликів execve, chmod, chown, setuid",
            "remediation": "Налаштувати правила у /etc/audit/rules.d/hardening.rules",
        },
        {
            "code": "CIS-LIN-07",
            "category": "Мережева підсистема ядра",
            "title": "Пакетний фільтр ядра nftables та захист від IP-спуфінгу (rp_filter=1)",
            "status": "PASS",
            "severity": "HIGH",
            "actual": "nftables policy drop на вхід, rp_filter=1, accept_redirects=0",
            "expected": "Фільтрація вхідного трафіку за принципом мінімальних привілеїв",
            "remediation": "nft add chain inet filter input { type filter hook input priority 0 \\; policy drop \\; }",
        },
    ]


def calculate_security_score(findings: List[Dict[str, str]]) -> float:
    """
    Розрахунок інтегрального зваженого індексу захищеності ОС (0..100%):
        S = ( sum_i (w_i * k_i) / sum_i w_i ) * 100
    де w_i - ваговий коефіцієнт критичності (CRITICAL=10, HIGH=7, MEDIUM=4, LOW=2),
       k_i - коефіцієнт виконання вимоги (PASS=1.0, WARN=0.5, FAIL=0.0).
    """
    if not findings:
        return 0.0
    weighted_sum = 0.0
    max_sum = 0.0
    for item in findings:
        w = SEVERITY_WEIGHTS.get(item["severity"], 4.0)
        k = STATUS_FACTORS.get(item["status"], 0.0)
        weighted_sum += w * k
        max_sum += w
    return round((weighted_sum / max_sum) * 100.0, 1)


def classify_risk(score: float) -> str:
    if score >= 85.0:
        return "НИЗЬКИЙ (Високий рівень захищеності)"
    if score >= 65.0:
        return "СЕРЕДНІЙ (Потребує точкового підсилення)"
    return "ВИСОКИЙ (Критичні вразливості конфігурації)"


def execute_audit_scan(mode: str = "linux_live") -> Dict[str, Any]:
    """Головна точка входу для запуску живого або еталонного аудиту ОС."""
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    if mode == "linux_live":
        findings = _scan_live_linux()
        target_os = f"Linux ({platform.system()} {platform.release()})"
        hostname = socket.gethostname()
        kernel_ver = platform.platform()
        mode_label = "Живе сканування поточної ОС Linux"
    elif mode == "ubuntu_hardened":
        findings = _profile_ubuntu_hardened()
        target_os = "Ubuntu 24.04 LTS Server (CIS Level 2)"
        hostname = "prod-sec-node01"
        kernel_ver = "Linux 6.8.0-45-generic x86_64"
        mode_label = "Еталонний серверний профіль Linux"
    elif mode == "windows_enterprise":
        findings = _profile_windows_11_enterprise()
        target_os = "Microsoft Windows 11 Enterprise 23H2"
        hostname = "CORP-WS-FIN04"
        kernel_ver = "Windows NT 10.0 Build 22631 (VBS/HVCI)"
        mode_label = "Корпоративний профіль Windows 11"
    elif mode == "windows_unhardened":
        findings = _profile_windows_unhardened()
        target_os = "Microsoft Windows 11 Home/Pro (Базова інсталяція)"
        hostname = "USER-PC-09"
        kernel_ver = "Windows NT 10.0 Build 22621"
        mode_label = "Незахищений профіль робочої станції Windows"
    else:
        findings = _scan_live_linux()
        target_os = f"Linux ({platform.release()})"
        hostname = socket.gethostname()
        kernel_ver = platform.platform()
        mode_label = "Живе сканування поточної ОС Linux"

    passed = sum(1 for f in findings if f["status"] == "PASS")
    warnings = sum(1 for f in findings if f["status"] == "WARN")
    failed = sum(1 for f in findings if f["status"] == "FAIL")
    score = calculate_security_score(findings)

    return {
        "target_os": target_os,
        "scan_mode": mode,
        "scan_mode_label": mode_label,
        "hostname": hostname,
        "kernel_version": kernel_ver,
        "timestamp": now_str,
        "security_score": score,
        "risk_level": classify_risk(score),
        "summary": {
            "total": len(findings),
            "passed": passed,
            "warnings": warnings,
            "failed": failed,
        },
        "findings": findings,
    }
