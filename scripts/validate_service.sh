#!/bin/bash
# Validate that the Security Observatory is running correctly

echo "Validating Security Observatory deployment..."

# Check if the service is running
if ! systemctl is-active --quiet security-observatory; then
    echo "ERROR: Security Observatory service is not running"
    systemctl status security-observatory --no-pager
    exit 1
fi

echo "✅ Service is running"

# Wait for the application to be ready
echo "Waiting for application to be ready..."
sleep 10

# Check if the application is responding on port 5000
for i in {1..30}; do
    if curl -f -s http://localhost:5000/api/stats > /dev/null; then
        echo "✅ Application is responding on port 5000"
        break
    fi
    
    if [ $i -eq 30 ]; then
        echo "ERROR: Application is not responding after 30 attempts"
        echo "Service status:"
        systemctl status security-observatory --no-pager
        echo "Recent logs:"
        journalctl -u security-observatory --no-pager -n 20
        exit 1
    fi
    
    echo "Attempt $i: Waiting for application to respond..."
    sleep 2
done

# Test the main endpoints
echo "Testing application endpoints..."

# Test dashboard
if curl -f -s http://localhost:5000/ > /dev/null; then
    echo "✅ Dashboard endpoint is working"
else
    echo "⚠️  Dashboard endpoint test failed"
fi

# Test CloudTrail endpoint
if curl -f -s http://localhost:5000/cloudtrail > /dev/null; then
    echo "✅ CloudTrail endpoint is working"
else
    echo "⚠️  CloudTrail endpoint test failed"
fi

# Test API stats endpoint
if curl -f -s http://localhost:5000/api/stats > /dev/null; then
    echo "✅ API stats endpoint is working"
else
    echo "⚠️  API stats endpoint test failed"
fi

echo "✅ Deployment validation completed successfully"
echo "Security Observatory is running and accessible"