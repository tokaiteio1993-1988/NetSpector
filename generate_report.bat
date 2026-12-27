@echo off
chcp 65001 > nul
title NetSpector - Security Audit Report Generator

echo ========================================================
echo         NetSpector - Security Audit Report Generator
echo ========================================================
echo.

set "PY="
where python >nul 2>nul && set "PY=python"
if not defined PY (where py >nul 2>nul && set "PY=py")

if defined PY (
    %PY% "%~dp0generate_report.py" %*
    if errorlevel 1 (
        echo.
        echo [!] NetSpector finished with an error ^(code %errorlevel%^). Check the messages above.
        echo.
        pause
    )
    goto :eof
)

echo [!] Python was not found on this computer ^(or it is not in PATH^).
echo [*] Opening the NetSpector web app in your browser instead...
echo.
if exist "%~dp0NetSpector.html" (
    start "" "%~dp0NetSpector.html"
) else (
    echo [!] NetSpector.html was not found next to this script. Re-download the repository.
    echo.
    pause
)
