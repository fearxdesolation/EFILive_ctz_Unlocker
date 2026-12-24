@echo off
rem Launch CTZ Unlocker from source. No args = GUI; with args = CLI.
cd /d "%~dp0"
if "%~1"=="" (
  start "" pythonw ctz_unlocker.py
) else (
  python ctz_unlocker.py %*
  pause
)