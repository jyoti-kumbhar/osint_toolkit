@echo off
title OSINT Toolkit Runner
echo ========================================================
echo Starting OSINT Toolkit (Localhost Passive Dashboard)
echo ========================================================

cd /d "%~dp0"

IF EXIST ".venv\Scripts\python.exe" (
    echo Using virtual environment .venv...
    ".venv\Scripts\python.exe" run.py
) ELSE (
    echo Using system Python...
    python run.py
)

pause
