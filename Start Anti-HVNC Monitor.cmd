@echo off
rem Opens the Anti-HVNC Monitor window. Windows asks for Administrator rights (recommended:
rem lets it check system programs too). If you answer No it still runs with your normal rights.
rem Uses AntiHVNC.exe when it is present; otherwise falls back to the PowerShell version.
if exist "%~dp0AntiHVNC.exe" (
  start "" "%~dp0AntiHVNC.exe"
) else (
  start "" powershell.exe -NoProfile -STA -ExecutionPolicy Bypass -WindowStyle Hidden -File "%~dp0HvncMonitorUI.ps1" -Elevate
)
