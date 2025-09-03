#!/bin/bash
# SIEM Docker Cleanup Script

echo "🧹 Cleaning up SIEM Docker resources..."

# Stop and remove containers
echo "🛑 Stopping containers..."
docker-compose down

# Option to remove volumes (data)
read -p "Do you want to remove all data volumes? (y/N): " -n 1 -r
echo
if [[ $REPLY =~ ^[Yy]$ ]]; then
    echo "🗑️  Removing data volumes..."
    docker volume rm siem_data siem_reports siem_logs 2>/dev/null || true
    echo "✅ Data volumes removed"
else
    echo "💾 Data volumes preserved"
fi

# Remove images
read -p "Do you want to remove Docker images? (y/N): " -n 1 -r
echo
if [[ $REPLY =~ ^[Yy]$ ]]; then
    echo "🗑️  Removing Docker images..."
    docker image rm siem_loganalysis-siem-tool siem_loganalysis-siem-analyzer 2>/dev/null || true
    echo "✅ Docker images removed"
else
    echo "💾 Docker images preserved"
fi

echo "✨ Cleanup complete!"
