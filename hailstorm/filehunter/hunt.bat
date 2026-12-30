@echo off
REM Interactive menu. Run as Administrator to include protected folders.
cd /d "%~dp0"
python hunt.py %*
pause
