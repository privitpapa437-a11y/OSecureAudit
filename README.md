# OSecureAudit - Програмна система аудиту захищеності ОС Linux та Windows

Клієнт-серверна вебсистема до курсової роботи на тему:
**«Порівняльний аналіз технологій захисту інформації в операційних системах Linux та Windows і розробка програмної системи аудиту захищеності ОС»**

**Виконав:** студент групи ФЕІ - 23 спеціальності 122 «Комп'ютерні науки» Федорів Т. Ю. (ЛНУ імені Івана Франка, ФЕКТ).

## Основні модулі проєкту
1. **ScannerModule (`backend/scanner.py`)** - аудит параметрів безпеки поточної ОС (`ASLR`, `kptr_restrict`, `dmesg_restrict`, `suid_dumpable`, права `/etc/passwd` і `/etc/shadow`, SUID-файли, політики паролів, AppArmor/SELinux) та перевірка еталонних профілів Windows 11 Enterprise і Ubuntu Server за рекомендаціями CIS Benchmarks.
2. **ComparatorModule (`backend/comparator.py`)** - багатокритеріальне порівняльне оцінювання механізмів захисту ОС Linux та Windows за 8 категоріями інформаційної безпеки з налаштуванням вагових коефіцієнтів.
3. **AccessPolicyModule (`backend/access_control.py`)** - інтерактивний симулятор перевірки прав доступу в ядрах ОС: порівняння `POSIX DAC + SELinux (Белла - ЛаПадули)` у Linux та `Mandatory Integrity Control (Біби) + NTFS DACL` у Windows.
4. **IntegrityModule (`backend/integrity.py`)** - контроль цілісності конфігураційних файлів (FIM) на основі `SHA-256` і `HMAC-SHA256` із виявленням несанкціонованих змін вмісту та прав доступу.
5. **AuthAuditModule (`backend/database.py`, `backend/main.py`)** - автентифікація користувачів із гешуванням паролів `PBKDF2-HMAC-SHA256`, рольове розмежування доступу (RBAC) та ведення журналу подій безпеки у базі даних SQLite.

## Структура репозиторію
- `backend/` - серверна частина на Python 3 / FastAPI / SQLite
- `frontend/` - клієнтський вебінтерфейс (HTML5, CSS3, JavaScript)
- `requirements.txt` - перелік Python-залежностей
- `run.py` - скрипт запуску локального сервера Uvicorn
- `start_windows.bat` / `start_linux.sh` - сценарії автоматичного розгортання та запуску

## Швидкий запуск

### У Windows 10 / 11
Двічі відкрийте файл `start_windows.bat` (або виконайте команди нижче в терміналі).

### У Linux / macOS або вручну з термінала
```bash
pip install -r requirements.txt
python run.py
```

Після запуску відкрийте у браузері адресу: `http://127.0.0.1:8000`

### Демонстраційні облікові записи
- `admin` / `AdminOS#2026` (адміністратор безпеки)
- `auditor` / `AuditOS#2026` (аудитор безпеки)
- `operator` / `OperOS#2026` (оператор системи)
