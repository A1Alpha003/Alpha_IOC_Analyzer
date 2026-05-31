@echo off
title IOC Analyzer — Build Script
color 0A
echo ============================================================
echo   Automated IOC Threat Intelligence Analyzer
echo   Build Script — CY334 L
echo   Authors: Anas Zeeshan ^& Faisal Ali
echo ============================================================
echo.

REM Check Python
python --version >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Python not found. Install Python 3.9+ and add to PATH.
    pause
    exit /b 1
)

echo [1/4] Installing dependencies...
pip install -r requirements.txt --quiet
if errorlevel 1 (
    echo [ERROR] Failed to install requirements.
    pause
    exit /b 1
)
echo       Done.

echo [2/4] Installing PyInstaller...
pip install pyinstaller --quiet
if errorlevel 1 (
    echo [ERROR] Failed to install PyInstaller.
    pause
    exit /b 1
)
echo       Done.

echo [3/4] Building executable...
if not exist "static" mkdir static
if not exist "static\keep.txt" echo. > static\keep.txt
python -m PyInstaller ioc_analyzer.spec --clean --noconfirm
if errorlevel 1 (
    echo [ERROR] Build failed. See output above.
    pause
    exit /b 1
)
echo       Done.

echo [4/4] Build complete!
echo.
echo ============================================================
echo   Executable: dist\IOC_Analyzer.exe
echo   Double-click it to run — browser will open automatically.
echo ============================================================
echo.
pause
