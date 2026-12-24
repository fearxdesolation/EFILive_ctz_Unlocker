@echo off
rem Rebuild the standalone CTZUnlocker.exe (requires: pip install pyinstaller)
cd /d "%~dp0"
python -m PyInstaller --noconfirm --onefile --windowed --name CTZUnlocker ctz_unlocker.py
echo.
echo Built: dist\CTZUnlocker.exe
pause