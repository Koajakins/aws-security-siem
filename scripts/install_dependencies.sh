#!/bin/bash
# Install dependencies for the Security Observatory

echo "Installing dependencies..."

# Update system packages
yum update -y

# Install Python 3 and pip if not already installed
yum install -y python3 python3-pip git

# Change to application directory
cd /opt/security-observatory

# Create virtual environment if it doesn't exist
if [ ! -d "venv" ]; then
    echo "Creating virtual environment..."
    python3 -m venv venv
fi

# Activate virtual environment
source venv/bin/activate

# Upgrade pip
pip install --upgrade pip

# Install Python dependencies
if [ -f "requirements.txt" ]; then
    echo "Installing Python packages from requirements.txt..."
    pip install -r requirements.txt
else
    echo "Installing default Python packages..."
    pip install boto3==1.34.0 flask==3.0.0 pandas==2.1.4 requests==2.31.0 python-dotenv==1.0.0 plotly==5.17.0 dash==2.16.1
fi

# Set proper permissions
chown -R ec2-user:ec2-user /opt/security-observatory
chmod +x /opt/security-observatory/src/main.py

# Create logs directory
mkdir -p /var/log/security-observatory
chown ec2-user:ec2-user /var/log/security-observatory

echo "Dependencies installation completed"