@echo off
cd /d "%~dp0"
python spider_web_v2.py
if errorlevel 1 pause
