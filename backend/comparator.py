"""
Модуль багатокритеріального порівняльного аналізу технологій захисту інформації
в операційних системах Linux та Windows (ComparatorModule).
"""

from __future__ import annotations

from typing import Any, Dict, List

SECURITY_DOMAINS: List[Dict[str, Any]] = [
    {
        "id": "dac",
        "domain": "Дискреційне розмежування доступу (DAC)",
        "linux_tech": "Класичні права POSIX (rwx для u/g/o, біти SUID/SGID/Sticky) + розширені списки POSIX.1e ACL (getfacl/setfacl).",
        "windows_tech": "Дескриптори безпеки об'єктів NTFS/реєстру: SID власника та гранулярні списки DACL (14 стандартних і спеціальних дозволів, спадкування ACE).",
        "linux_score": 8.4,
        "windows_score": 9.4,
        "key_difference": "Windows NTFS DACL забезпечує тоншу вбудовану гранулярність прав та механізми заборони (Explicit Deny ACE) «з коробки», тоді як POSIX у Linux є лаконічнішим, прозорішим для аудиту й доповнюється POSIX ACL.",
    },
    {
        "id": "mac",
        "domain": "Мандатний та ізоляційний контроль (MAC)",
        "linux_tech": "Фреймворк Linux Security Modules (LSM): SELinux (Type Enforcement, RBAC, MLS за Белла–ЛаПадули), AppArmor (шляхові профілі), Tomoyo, Landlock.",
        "windows_tech": "Mandatory Integrity Control (MIC: Untrusted, Low, Medium, High, System), User Account Control (UAC), AppContainer та Windows Defender Application Control (WDAC).",
        "linux_score": 9.7,
        "windows_score": 8.3,
        "key_difference": "Linux підтримує повноцінний багатокатегорійний мандатний контроль конфіденційності та цілісності на рівні ядра (SELinux MLS/TE), тоді як Windows зосереджується на моделі цілісності Біба (MIC) і контролі підписів коду.",
    },
    {
        "id": "auth",
        "domain": "Ідентифікація, автентифікація та керування сесіями",
        "linux_tech": "Модульна архітектура PAM (Pluggable Authentication Modules), /etc/shadow (yescrypt/SHA-512), SSH Public-Key (Ed25519), SSSD + Kerberos/LDAP, FIDO2.",
        "windows_tech": "Підсистема LSA (LSASS), маркери доступу (Access Tokens із SID та привілеями), Active Directory Kerberos v5, Windows Hello for Business (TPM/біометрія), Credential Guard.",
        "linux_score": 9.0,
        "windows_score": 9.5,
        "key_difference": "Windows має неперевершену централізовану доменну інтеграцію Active Directory / Entra ID та апаратну біометрію Windows Hello, тоді як Linux PAM забезпечує максимальну гнучкість конфігурування стеків автентифікації для серверів.",
    },
    {
        "id": "crypto",
        "domain": "Криптографічний захист файлової підсистеми та дисків",
        "linux_tech": " Підсистема ядра dm-crypt / LUKS2 (AES-XTS-PLAIN64, ChaCha20, KDF Argon2id), fscrypt (шифрування каталогів ext4/f2fs), інтеграція з TPM 2.0 (systemd-cryptenroll).",
        "windows_tech": "Повнодискове шифрування BitLocker (XTS-AES-128/256 з TPM 2.0 + PIN + Recovery Key у AD) та прозоре пофайлове шифрування EFS (Encrypting File System на базі сертифікатів X.509).",
        "linux_score": 9.5,
        "windows_score": 9.3,
        "key_difference": "LUKS2 відкритий для криптоаналізу й використовує стійкий до GPU-перебору Argon2id, тоді як BitLocker + EFS забезпечує безшовне корпоративне відновлення ключів через Active Directory.",
    },
    {
        "id": "kernel_mem",
        "domain": "Захист ядра, пам'яті та ізоляція процесів",
        "linux_tech": "ASLR/KASLR, NX/SMEP/SMAP, Linux Capabilities (поділ прав root на ~41 привілей), Cgroups v2 + Namespaces (контейнерна ізоляція), фільтрація системних викликів Seccomp-BPF.",
        "windows_tech": "Kernel Patch Protection (PatchGuard), Virtualization-Based Security (VBS), Hypervisor-Protected Code Integrity (HVCI), Control Flow Guard (CFG), DEP/ASLR, Windows Sandbox.",
        "linux_score": 9.6,
        "windows_score": 9.2,
        "key_difference": "Linux є світовим стандартом легкої ізоляції процесів (Namespaces + Seccomp-BPF + Capabilities), а Windows активно використовує гіпервізор Hyper-V (VBS/HVCI) для захисту цілісності ядра від руткітів.",
    },
    {
        "id": "network",
        "domain": "Мережева безпека та пакетна фільтрація",
        "linux_tech": "Підсистема ядра Netfilter (nftables / iptables), високошвидкісна фільтрація eBPF/XDP на рівні драйвера мережевої карти, WireGuard у просторі ядра, TCP Wrappers.",
        "windows_tech": "Windows Filtering Platform (WFP), профільований брандмауер Windows Defender Firewall with Advanced Security (інтеграція з IPSec та правилами для конкретних .exe служб).",
        "linux_score": 9.6,
        "windows_score": 8.4,
        "key_difference": "Linux із nftables та eBPF/XDP демонструє значно вищу продуктивність та програмованість при захисті від DDoS на рівні ядра, тоді як Windows зручніший у прив'язці мережевих правил до конкретних GUI-застосунків.",
    },
    {
        "id": "audit",
        "domain": "Аудит подій безпеки, моніторинг та верифікація коду",
        "linux_tech": "Підсистема ядра Linux Audit (auditd — перехоплення системних викликів), journald/rsyslog, IMA/EVM (Integrity Measurement Architecture), відкритий вихідний код ядра.",
        "windows_tech": "Event Tracing for Windows (ETW), структуровані журнали Security Event Log (XML/EVTX), Sysmon, AMSI (Antimalware Scan Interface для перевірки скриптів PowerShell у пам'яті).",
        "linux_score": 9.1,
        "windows_score": 9.3,
        "key_difference": "Windows має вбудований інтерфейс AMSI для перехоплення безфайлових атак у пам'яті інтерпретаторів і багаті EVTX-події, натомість Linux забезпечує повну відкритість коду та криптографічну атестацію IMA/EVM.",
    },
    {
        "id": "tco_surface",
        "domain": "Мінімізація поверхні атаки та прозорість конфігурації",
        "linux_tech": "Можливість побудови мінімального образу без GUI (кілька десятків МБ), текстові конфігураційні файли у /etc (ідеально для GitOps, Ansible, OpenSCAP), швидке оновлення без перезавантаження (Livepatch).",
        "windows_tech": "Монолітніша графічна підсистема (навіть у Server Core зберігається значна база Win32/COM/RPC служб), бінарний Реєстр Windows, централізоване керування через GPO / Intune.",
        "linux_score": 9.7,
        "windows_score": 7.6,
        "key_difference": "Поверхня атаки мінімальної серверної інсталяції Linux суттєво менша за рахунок відсутності зайвих RPC/COM/GUI-підсистем, тоді як Windows виграє у зручності централізованого адміністрування робочих місць через Group Policy.",
    },
]

SCENARIO_WEIGHTS: Dict[str, Dict[str, Any]] = {
    "server_cloud": {
        "name": "Серверна та хмарна інфраструктура (Web / DB / Cloud)",
        "description": "Пріоритет: мінімальна поверхня атаки, мандатна ізоляція (SELinux/Seccomp), мережева фільтрація eBPF/nftables та автоматизований аудит.",
        "weights": {
            "dac": 0.10,
            "mac": 0.18,
            "auth": 0.10,
            "crypto": 0.12,
            "kernel_mem": 0.18,
            "network": 0.14,
            "audit": 0.08,
            "tco_surface": 0.10,
        },
    },
    "corp_workstation": {
        "name": "Корпоративна робоча станція користувача (Enterprise Endpoint)",
        "description": "Пріоритет: доменна автентифікація (AD/Hello), гранулярні ACL, захист пам'яті VBS/HVCI, BitLocker з відновленням ключів та інспекція скриптів AMSI.",
        "weights": {
            "dac": 0.16,
            "mac": 0.08,
            "auth": 0.22,
            "crypto": 0.14,
            "kernel_mem": 0.12,
            "network": 0.08,
            "audit": 0.14,
            "tco_surface": 0.06,
        },
    },
    "critical_infra": {
        "name": "Об'єкти критичної інформаційної інфраструктури (КІІ / ОВІ)",
        "description": "Пріоритет: суворий мандатний контроль конфіденційності (MLS), прозорість коду для сертифікації, криптозахист носіїв та неперервний аудит подій.",
        "weights": {
            "dac": 0.10,
            "mac": 0.24,
            "auth": 0.12,
            "crypto": 0.16,
            "kernel_mem": 0.14,
            "network": 0.08,
            "audit": 0.10,
            "tco_surface": 0.06,
        },
    },
    "balanced": {
        "name": "Універсальний збалансований профіль оцінювання",
        "description": "Рівномірне врахування всіх 8 доменів захисту інформації в операційній системі.",
        "weights": {
            "dac": 0.125,
            "mac": 0.125,
            "auth": 0.125,
            "crypto": 0.125,
            "kernel_mem": 0.125,
            "network": 0.125,
            "audit": 0.125,
            "tco_surface": 0.125,
        },
    },
}


def evaluate_os_comparison(scenario_id: str = "balanced") -> Dict[str, Any]:
    scenario = SCENARIO_WEIGHTS.get(scenario_id, SCENARIO_WEIGHTS["balanced"])
    weights = scenario["weights"]

    linux_weighted = 0.0
    windows_weighted = 0.0
    breakdown = []

    for dom in SECURITY_DOMAINS:
        w = weights.get(dom["id"], 0.125)
        l_contrib = dom["linux_score"] * w * 10.0
        w_contrib = dom["windows_score"] * w * 10.0
        linux_weighted += l_contrib
        windows_weighted += w_contrib
        breakdown.append(
            {
                **dom,
                "weight": round(w, 3),
                "linux_weighted": round(l_contrib, 2),
                "windows_weighted": round(w_contrib, 2),
            }
        )

    linux_total = round(linux_weighted, 1)
    windows_total = round(windows_weighted, 1)

    if linux_total > windows_total + 1.5:
        recommendation = (
            f"Для сценарію «{scenario['name']}» рекомендовано ОС сімейства Linux "
            f"(перевага +{round(linux_total - windows_total, 1)} бала за рахунок мандатної ізоляції LSM, "
            "мінімальної поверхні атаки та ядерної фільтрації трафіку)."
        )
    elif windows_total > linux_total + 1.5:
        recommendation = (
            f"Для сценарію «{scenario['name']}» перевагу демонструє ОС Microsoft Windows 11 / Server "
            f"(+{round(windows_total - linux_total, 1)} бала завдяки інтеграції Active Directory, NTFS DACL, "
            "апаратному захисту VBS/HVCI та контролю безфайлових загроз AMSI)."
        )
    else:
        recommendation = (
            f"Для сценарію «{scenario['name']}» обидві операційні системи забезпечують "
            "паритетно високий рівень захищеності за умови дотримання еталонних профілів CIS Benchmarks."
        )

    return {
        "scenario_id": scenario_id if scenario_id in SCENARIO_WEIGHTS else "balanced",
        "scenario_name": scenario["name"],
        "scenario_description": scenario["description"],
        "available_scenarios": [
            {"id": k, "name": v["name"]} for k, v in SCENARIO_WEIGHTS.items()
        ],
        "linux_total_score": linux_total,
        "windows_total_score": windows_total,
        "recommendation": recommendation,
        "domains": breakdown,
    }
