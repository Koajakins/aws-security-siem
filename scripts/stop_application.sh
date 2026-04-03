#!/bin/bash
# Stop the Security Observatory application

echo "Stopping Security Observatory application..."

# Stop the systemd service
if systemctl is-active --quiet security-observatory; then
    echo "Stopping security-observatory service..."
    systemctl stop security-observatory
    echo "Service stopped successfully"
else
    echo "Service is not running"
fi

# Kill any remaining Python processes for the application
pkill -f "python3 src/main.py" || echo "No application processes found"

echo "Application stop completed"