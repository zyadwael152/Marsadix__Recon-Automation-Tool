@echo off
REM marsadix ... on Windows -> runs the Docker image. Results land in <repo>\data\.
set "REPO=%~dp0.."
if not exist "%REPO%\data\output" mkdir "%REPO%\data\output"
set "DC=docker compose -f "%REPO%\docker-compose.yml""

if /I "%~1"=="web-recon" (
  shift
  %DC% run --rm --entrypoint marsadix-web-recon marsadix --db /data/marsadix.db --output-dir /data/output %1 %2 %3 %4 %5 %6 %7 %8 %9
  exit /b %errorlevel%
)
if /I "%~1"=="ct-monitor" (
  %DC% --profile ct up -d certstream
  timeout /t 2 >nul
  %DC% run --rm -e CERTSTREAM_URL=ws://certstream:8080/ marsadix %*
  %DC% --profile ct stop certstream >nul 2>&1
  exit /b 0
)
%DC% run --rm marsadix %*
