@echo off
rem Harmless test: makes the Anti-HVNC Monitor turn RED for 60 seconds, then cleans everything up.
rem Open the monitor first, then double-click this file and watch the monitor.
rem Pick scenarios: "Run red-threat test.cmd" HiddenDesktop,RatPorts
set SCEN=%~1
if "%SCEN%"=="" set SCEN=All
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Simulate-RedThreats.ps1" -Scenario %SCEN% -Seconds 60
pause
