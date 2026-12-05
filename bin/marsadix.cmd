@echo off
REM marsadix ... on Windows -> runs the Docker image. Results land in <repo>\data\.
if not exist "%~dp0..\data\output" mkdir "%~dp0..\data\output"
docker compose -f "%~dp0..\docker-compose.yml" run --rm marsadix %*
