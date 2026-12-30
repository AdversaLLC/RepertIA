@echo off
REM Find every AI model file on all drives (or the folders you give) and report duplicates.
REM   find-ai-models.bat D:\ E:\ --collect D:\Models --fix-extensions
cd /d "%~dp0"
if "%~1"=="" (python hunt.py --all-drives --types ai --min-size 1M) else (python hunt.py --types ai --min-size 1M %*)
