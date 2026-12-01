@echo off
rem Builds AntiHVNC.exe from src\AntiHVNC and copies it next to this file.
rem Needs the .NET SDK (winget install Microsoft.DotNet.SDK.10). The exe itself needs nothing extra:
rem it runs on the .NET Framework 4.8 that every Windows 10 / 11 PC already has.
setlocal
set DOTNET_CLI_TELEMETRY_OPTOUT=1
cd /d "%~dp0"
dotnet build "src\AntiHVNC\AntiHVNC.csproj" -c Release -nologo -v minimal
if errorlevel 1 (
  echo.
  echo BUILD FAILED
  exit /b 1
)
copy /y "src\AntiHVNC\bin\Release\AntiHVNC.exe" "%~dp0AntiHVNC.exe" >nul
if errorlevel 1 (
  echo.
  echo Build OK, but AntiHVNC.exe could not be replaced - close the running monitor and run build.cmd again.
  exit /b 2
)
echo.
echo Built: %~dp0AntiHVNC.exe
