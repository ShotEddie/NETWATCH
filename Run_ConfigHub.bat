@echo off
chcp 65001 >nul
cd /d "%~dp0"
title ConfigHub
python --version >nul 2>&1 || (echo Python is not installed. & pause & exit /b)
python -c "import flask, yaml" >nul 2>&1 || python -m pip install -r requirements.txt
python confighub.py
pause
