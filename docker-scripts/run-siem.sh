#!/bin/bash
# SIEM Log Analysis Tool - Docker Run Script

echo "🛡️  Starting SIEM Log Analysis Tool in Docker..."

# Create input directory if it doesn't exist
mkdir -p input/windows input/linux

# Check if we have sample data, if not create it
if [ ! -f "input/windows/security_events.json" ] && [ ! -f "input/linux/auth.log" ]; then
    echo "📝 No input data found. Generating sample data..."
    python siem_tool/test_data.py .
fi

# Build and start the containers
echo "🔨 Building Docker containers..."
docker-compose build

echo "🚀 Starting SIEM services..."
docker-compose up -d siem-tool

# Wait for service to be ready
echo "⏳ Waiting for SIEM dashboard to be ready..."
sleep 15

# Check if service is running
if docker-compose ps | grep -q "siem-tool.*Up"; then
    echo "✅ SIEM Dashboard is running!"
    echo ""
    echo "🌐 Access the dashboard at: http://localhost:5000"
    echo ""
    echo "📋 Available commands:"
    echo "  docker-compose exec siem-tool python -m siem_tool analyze    # Run analysis"
    echo "  docker-compose exec siem-tool python -m siem_tool stats      # Show stats"
    echo "  docker-compose exec siem-tool python -m siem_tool report     # Generate reports"
    echo "  docker-compose logs -f siem-tool                             # View logs"
    echo "  docker-compose down                                           # Stop services"
    echo ""
    echo "📁 Data is persisted in Docker volumes:"
    echo "  - Database: siem_data volume"
    echo "  - Reports: siem_reports volume"  
    echo "  - Logs: siem_logs volume"
else
    echo "❌ Failed to start SIEM services. Check logs:"
    docker-compose logs siem-tool
    exit 1
fi
