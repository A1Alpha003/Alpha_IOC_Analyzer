#!/bin/bash
echo "============================================================"
echo "  Automated IOC Threat Intelligence Analyzer"
echo "  Build Script — CY334 L"
echo "============================================================"
echo

# Install deps
echo "[1/3] Installing dependencies..."
pip install -r requirements.txt -q || { echo "Failed"; exit 1; }

echo "[2/3] Installing PyInstaller..."
pip install pyinstaller -q || { echo "Failed"; exit 1; }

echo "[3/3] Building executable..."
pyinstaller ioc_analyzer.spec --clean --noconfirm || { echo "Build failed"; exit 1; }

echo
echo "============================================================"
echo "  Executable: dist/IOC_Analyzer"
echo "  Run: ./dist/IOC_Analyzer"
echo "============================================================"
