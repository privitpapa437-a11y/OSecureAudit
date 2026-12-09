@echo off
chcp 65001 >nul
title OSecureAudit — Запуск вебплатформи аудиту захищеності ОС
echo ===============================================================
echo   OSecureAudit — Система аудиту та порівняння безпеки ОС
echo   Виконав: студент групи ФЕІ-23 Федорів Т. Ю.
echo ===============================================================
echo.
echo [1/2] Перевірка та встановлення залежностей Python...
python -m pip install -q -r requirements.txt
if %errorlevel% neq 0 (
    echo Помилка: переконайтеся, що на комп'ютері встановлено Python 3.10+ з прапорцем "Add Python to PATH".
    pause
    exit /b 1
)
echo [2/2] Запуск локального сервера на http://127.0.0.1:8000 ...
start "" http://127.0.0.1:8000
python run.py
pause
