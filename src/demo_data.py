#!/usr/bin/env python3
"""
Demo Data Generator
Creates sample security data for testing the pipeline without AWS credentials
"""

import json
import random
from datetime import datetime, timedelta
from storage.database import Database
from processors.security_analyzer import SecurityAnalyzer

def generate_demo_cloudtrail_events(count: int = 50):
    """Generate demo CloudTrail events"""
    events = []
    event_names = [
        'ConsoleLogin', 'AssumeRole', 'CreateUser', 'DeleteUser', 
        'AttachUserPolicy', 'DetachUserPolicy', 'GetSessionToken',
        'DescribeInstances', 'RunInstances', 'TerminateInstances'
    ]
    
    users = ['alice', 'bob', 'charlie', 'root', 'service-account']
    source_ips = ['192.168.1.100', '10.0.1.50', '203.0.113.1', '198.51.100.1', '172.16.0.10']
    
    for i in range(count):
        event_time = datetime.utcnow() - timedelta(hours=random.randint(0, 24))
        
        event = {
            'event_time': event_time.isoformat(),
            'event_name': random.choice(event_names),
            'user_name': random.choice(users),
            'source_ip': random.choice(source_ips),
            'user_agent': 'aws-cli/2.0.0 Python/3.8.0',
            'aws_region': 'us-east-1',
            'event_source': 'iam.amazonaws.com',
            'resources': json.dumps([{'resourceName': f'resource-{i}'}]),
            'cloud_trail_event': json.dumps({'eventVersion': '1.05'})
        }
        events.append(event)
    
    return events

def generate_demo_guardduty_findings(count: int = 10):
    """Generate demo GuardDuty findings"""
    findings = []
    finding_types = [
        'Backdoor:EC2/XORDDOS',
        'CryptoCurrency:EC2/BitcoinTool.B!DNS',
        'Malware:EC2/SuspiciousFile.Test',
        'Recon:EC2/PortProbeUnprotectedPort',
        'Trojan:EC2/BlackholeTraffic'
    ]
    
    severities = ['LOW', 'MEDIUM', 'HIGH']
    
    for i in range(count):
        created_time = datetime.utcnow() - timedelta(hours=random.randint(0, 72))
        
        finding = {
            'finding_id': f'demo-finding-{i:04d}',
            'detector_id': 'demo-detector-123',
            'type': random.choice(finding_types),
            'severity': random.choice(severities),
            'title': f'Demo Security Finding {i+1}',
            'description': f'This is a demo security finding for testing purposes. Finding ID: {i+1}',
            'created_at': created_time.isoformat(),
            'updated_at': created_time.isoformat(),
            'service': json.dumps({'serviceName': 'guardduty'}),
            'resource': json.dumps({'instanceDetails': {'instanceId': f'i-{i:08x}'}})
        }
        findings.append(finding)
    
    return findings

def generate_demo_vpc_flow_logs(count: int = 100):
    """Generate demo VPC Flow Logs"""
    flow_logs = []
    protocols = ['6', '17', '1']  # TCP, UDP, ICMP
    actions = ['ACCEPT', 'REJECT']
    source_ips = ['192.168.1.100', '10.0.1.50', '203.0.113.1', '198.51.100.1']
    dest_ips = ['10.0.1.10', '10.0.1.20', '10.0.1.30', '8.8.8.8', '1.1.1.1']
    
    for i in range(count):
        timestamp = datetime.utcnow() - timedelta(minutes=random.randint(0, 1440))
        
        log = {
            'timestamp': timestamp.isoformat(),
            'account_id': '123456789012',
            'interface_id': f'eni-{i:08x}',
            'srcaddr': random.choice(source_ips),
            'dstaddr': random.choice(dest_ips),
            'srcport': str(random.randint(1024, 65535)),
            'dstport': str(random.choice([80, 443, 22, 3389, 53, 25])),
            'protocol': random.choice(protocols),
            'packets': str(random.randint(1, 100)),
            'bytes': str(random.randint(64, 10000)),
            'start': str(int(timestamp.timestamp())),
            'end': str(int(timestamp.timestamp()) + random.randint(1, 300)),
            'action': random.choice(actions),
            'flow_log_status': 'OK'
        }
        flow_logs.append(log)
    
    return flow_logs

def main():
    """Generate and store demo data"""
    print("🔄 Generating demo security data...")
    
    # Initialize database
    db = Database()
    analyzer = SecurityAnalyzer()
    
    # Generate demo data
    cloudtrail_events = generate_demo_cloudtrail_events(50)
    guardduty_findings = generate_demo_guardduty_findings(10)
    vpc_flow_logs = generate_demo_vpc_flow_logs(100)
    
    print(f"Generated {len(cloudtrail_events)} CloudTrail events")
    print(f"Generated {len(guardduty_findings)} GuardDuty findings")
    print(f"Generated {len(vpc_flow_logs)} VPC Flow Logs")
    
    # Store raw data
    db.store_cloudtrail_events(cloudtrail_events)
    db.store_guardduty_findings(guardduty_findings)
    db.store_vpc_flow_logs(vpc_flow_logs)
    
    # Analyze for threats
    print("🔍 Analyzing data for security threats...")
    cloudtrail_alerts = analyzer.analyze_cloudtrail_events(cloudtrail_events)
    guardduty_alerts = analyzer.analyze_guardduty_findings(guardduty_findings)
    vpc_alerts = analyzer.analyze_vpc_flow_logs(vpc_flow_logs)
    
    # Combine all alerts
    all_alerts = cloudtrail_alerts + guardduty_alerts + vpc_alerts
    
    # Correlate alerts
    correlated_alerts = analyzer.correlate_alerts(all_alerts)
    all_alerts.extend(correlated_alerts)
    
    # Store alerts
    db.store_security_alerts(all_alerts)
    
    print(f"🚨 Generated {len(all_alerts)} security alerts")
    print("✅ Demo data generation complete!")
    print("\n🌐 Start the dashboard with: python src/main.py")
    print("📊 Then visit: http://localhost:5000")

if __name__ == "__main__":
    main()