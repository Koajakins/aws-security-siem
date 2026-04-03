#!/bin/bash
# Start the Security Observatory application

echo "Starting Security Observatory application..."

# Ensure the service is enabled
systemctl enable security-observatory

# Update the systemd service to use virtual environment
cat > /etc/systemd/system/security-observatory.service << 'EOF'
[Unit]
Description=AWS Security Observatory
After=network.target

[Service]
Type=simple
User=ec2-user
WorkingDirectory=/opt/security-observatory
Environment=PATH=/opt/security-observatory/venv/bin:/usr/local/bin:/usr/bin:/bin
ExecStart=/opt/security-observatory/venv/bin/python src/main.py
Restart=always
RestartSec=10
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
EOF

# Reload systemd and start the service
systemctl daemon-reload
systemctl start security-observatory

# Wait a moment for the service to start
sleep 5

# Check if service started successfully
if systemctl is-active --quiet security-observatory; then
    echo "Security Observatory started successfully"
    systemctl status security-observatory --no-pager
else
    echo "Failed to start Security Observatory"
    systemctl status security-observatory --no-pager
    journalctl -u security-observatory --no-pager -n 20
    exit 1
fi

echo "Application start completed"