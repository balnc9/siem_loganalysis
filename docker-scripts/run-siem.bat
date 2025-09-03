@echo off
REM SIEM Log Analysis Tool - Docker Run Script (Windows)

echo 🛡️  Starting SIEM Log Analysis Tool in Docker...

REM Create input directory if it doesn't exist
if not exist "input\windows" mkdir input\windows
if not exist "input\linux" mkdir input\linux

REM Check if we have sample data, if not create it
if not exist "input\windows\security_events.json" if not exist "input\linux\auth.log" (
    echo 📝 No input data found. Generating sample data...
    python siem_tool/test_data.py .
)

REM Build and start the containers
echo 🔨 Building Docker containers...
docker-compose build

echo 🚀 Starting SIEM services...
docker-compose up -d siem-tool

REM Wait for service to be ready
echo ⏳ Waiting for SIEM dashboard to be ready...
timeout /t 15 /nobreak >nul

REM Check if service is running
docker-compose ps | findstr "siem-tool.*Up" >nul
if %errorlevel%==0 (
    echo ✅ SIEM Dashboard is running!
    echo.
    echo 🌐 Access the dashboard at: http://localhost:5000
    echo.
    echo 📋 Available commands:
    echo   docker-compose exec siem-tool python -m siem_tool analyze    # Run analysis
    echo   docker-compose exec siem-tool python -m siem_tool stats      # Show stats
    echo   docker-compose exec siem-tool python -m siem_tool report     # Generate reports
    echo   docker-compose logs -f siem-tool                             # View logs
    echo   docker-compose down                                           # Stop services
    echo.
    echo 📁 Data is persisted in Docker volumes:
    echo   - Database: siem_data volume
    echo   - Reports: siem_reports volume
    echo   - Logs: siem_logs volume
) else (
    echo ❌ Failed to start SIEM services. Check logs:
    docker-compose logs siem-tool
    exit /b 1
)
