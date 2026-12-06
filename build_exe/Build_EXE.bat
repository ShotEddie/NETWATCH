@echo off
chcp 65001 >nul
title ConfigHub build
cd /d "%~dp0\.."
python --version >nul 2>&1 || (echo Python is not installed. & pause & exit /b 1)
python -m pip install -r requirements.txt pyinstaller || (echo pip failed. & pause & exit /b 1)
if exist build rmdir /s /q build
python -m PyInstaller --noconfirm --clean --distpath dist --workpath build build_exe\ConfigHub.spec || (echo Build failed. & pause & exit /b 1)
echo.
echo Done: %cd%\dist\ConfigHub.exe
pause
