@echo off
REM SIEM Docker Cleanup Script (Windows)

echo 🧹 Cleaning up SIEM Docker resources...

REM Stop and remove containers
echo 🛑 Stopping containers...
docker-compose down

REM Option to remove volumes (data)
set /p choice="Do you want to remove all data volumes? (y/N): "
if /i "%choice%"=="y" (
    echo 🗑️  Removing data volumes...
    docker volume rm siem_data siem_reports siem_logs 2>nul
    echo ✅ Data volumes removed
) else (
    echo 💾 Data volumes preserved
)

REM Remove images
set /p choice="Do you want to remove Docker images? (y/N): "
if /i "%choice%"=="y" (
    echo 🗑️  Removing Docker images...
    docker image rm siem_loganalysis-siem-tool siem_loganalysis-siem-analyzer 2>nul
    echo ✅ Docker images removed
) else (
    echo 💾 Docker images preserved
)

echo ✨ Cleanup complete!
