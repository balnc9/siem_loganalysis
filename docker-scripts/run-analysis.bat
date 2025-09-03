@echo off
REM SIEM Analysis - Docker Script (Windows)

echo 🔍 Running SIEM Analysis in Docker...

REM Start analysis service (runs once and exits)
docker-compose up siem-analyzer

echo 📊 Analysis complete! Check the reports:
echo   docker-compose exec siem-tool ls -la /app/reports/
echo.
echo 📈 To view reports:
echo   docker cp siem-log-analyzer:/app/reports ./docker-reports
echo   start docker-reports/daily_*.html
