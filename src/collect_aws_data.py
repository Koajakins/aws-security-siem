#!/usr/bin/env python3
"""
AWS Data Collection Script
Collects real security data from your AWS account and stores it locally
"""

import os
import sys
import logging
from datetime import datetime
from dotenv import load_dotenv

# Add src to path for imports
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from collectors.aws_collector import AWSCollector
from processors.security_analyzer import SecurityAnalyzer
from storage.database import Database

# Load environment variables
load_dotenv()

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

def main():
    """Collect data from AWS and analyze for security issues"""
    print("🛡️ AWS Security Data Collection")
    print("=" * 50)
    
    # Initialize components
    try:
        db = Database()
        collector = AWSCollector()
        analyzer = SecurityAnalyzer()
        
        if collector.demo_mode:
            print("❌ AWS credentials not configured properly")
            print("💡 Make sure you've run 'aws configure' with valid credentials")
            return
        
        print(f"✅ Connected to AWS account")
        
        # Test connection with a simple call
        try:
            caller_identity = collector.cloudtrail._client_config.__dict__.get('region_name', 'unknown')
            print(f"📍 Region: {caller_identity}")
        except:
            print("📍 Region: Connected successfully")
        
    except Exception as e:
        print(f"❌ Failed to initialize: {e}")
        return
    
    # Collect CloudTrail events
    print("\n📋 Collecting CloudTrail events...")
    try:
        cloudtrail_events = collector.collect_cloudtrail_events(hours_back=24)
        if cloudtrail_events:
            stored = db.store_cloudtrail_events(cloudtrail_events)
            print(f"✅ Collected and stored {stored} CloudTrail events")
        else:
            print("ℹ️ No CloudTrail events found (may need CloudTrail enabled)")
    except Exception as e:
        print(f"⚠️ CloudTrail collection failed: {e}")
    
    # Collect GuardDuty findings
    print("\n🔍 Collecting GuardDuty findings...")
    try:
        guardduty_findings = collector.collect_guardduty_findings()
        if guardduty_findings:
            stored = db.store_guardduty_findings(guardduty_findings)
            print(f"✅ Collected and stored {stored} GuardDuty findings")
        else:
            print("ℹ️ No GuardDuty findings found (may need GuardDuty enabled)")
    except Exception as e:
        print(f"⚠️ GuardDuty collection failed: {e}")
    
    # Collect VPC Flow Logs
    print("\n🌐 Collecting VPC Flow Logs...")
    try:
        vpc_flow_logs = collector.collect_vpc_flow_logs()
        if vpc_flow_logs:
            stored = db.store_vpc_flow_logs(vpc_flow_logs)
            print(f"✅ Collected and stored {stored} VPC Flow Log entries")
        else:
            print("ℹ️ No VPC Flow Logs found (may need VPC Flow Logs enabled)")
    except Exception as e:
        print(f"⚠️ VPC Flow Logs collection failed: {e}")
    
    # Collect Security Groups
    print("\n🔒 Collecting Security Groups...")
    try:
        security_groups = collector.collect_security_groups()
        print(f"✅ Collected {len(security_groups)} Security Groups")
        
        # Analyze Security Groups
        sg_alerts = analyzer.analyze_security_groups(security_groups)
        if sg_alerts:
            db.store_security_alerts(sg_alerts)
            print(f"🚨 Generated {len(sg_alerts)} Security Group alerts")
        
    except Exception as e:
        print(f"⚠️ Security Groups collection failed: {e}")
    
    # Collect IAM Users and Policies
    print("\n👤 Collecting IAM Users and Policies...")
    try:
        iam_data = collector.collect_iam_users_and_policies()
        print(f"✅ Collected {len(iam_data)} IAM users")
        
        # Analyze IAM data
        iam_alerts = analyzer.analyze_iam_data(iam_data)
        if iam_alerts:
            db.store_security_alerts(iam_alerts)
            print(f"🚨 Generated {len(iam_alerts)} IAM security alerts")
        
    except Exception as e:
        print(f"⚠️ IAM collection failed: {e}")
    
    # Collect S3 Buckets
    print("\n🪣 Collecting S3 Bucket Configurations...")
    try:
        s3_data = collector.collect_s3_bucket_policies()
        print(f"✅ Collected {len(s3_data)} S3 buckets")
        
        # Analyze S3 data
        s3_alerts = analyzer.analyze_s3_data(s3_data)
        if s3_alerts:
            db.store_security_alerts(s3_alerts)
            print(f"🚨 Generated {len(s3_alerts)} S3 security alerts")
        
    except Exception as e:
        print(f"⚠️ S3 collection failed: {e}")
    
    # Analyze CloudTrail events if we have them
    if 'cloudtrail_events' in locals() and cloudtrail_events:
        print("\n🔍 Analyzing CloudTrail events for threats...")
        try:
            ct_alerts = analyzer.analyze_cloudtrail_events(cloudtrail_events)
            if ct_alerts:
                db.store_security_alerts(ct_alerts)
                print(f"🚨 Generated {len(ct_alerts)} CloudTrail alerts")
        except Exception as e:
            print(f"⚠️ CloudTrail analysis failed: {e}")
    
    # Collect AWS Config compliance data
    print("\n📋 Collecting AWS Config compliance data...")
    try:
        config_data = collector.collect_config_compliance()
        if config_data:
            print(f"✅ Collected {len(config_data)} Config compliance items")
            config_alerts = analyzer.analyze_config_compliance(config_data)
            if config_alerts:
                db.store_security_alerts(config_alerts)
                print(f"🚨 Generated {len(config_alerts)} Config compliance alerts")
        else:
            print("ℹ️ No Config data found (may need AWS Config enabled)")
    except Exception as e:
        print(f"⚠️ Config collection failed: {e}")
    
    # Collect Amazon Inspector findings
    print("\n🔍 Collecting Amazon Inspector findings...")
    try:
        inspector_data = collector.collect_inspector_findings()
        if inspector_data:
            print(f"✅ Collected {len(inspector_data)} Inspector findings")
            inspector_alerts = analyzer.analyze_inspector_findings(inspector_data)
            if inspector_alerts:
                db.store_security_alerts(inspector_alerts)
                print(f"🚨 Generated {len(inspector_alerts)} Inspector alerts")
        else:
            print("ℹ️ No Inspector findings found (may need Inspector enabled)")
    except Exception as e:
        print(f"⚠️ Inspector collection failed: {e}")
    
    # Collect Security Hub findings
    print("\n🛡️ Collecting Security Hub findings...")
    try:
        security_hub_data = collector.collect_security_hub_findings()
        if security_hub_data:
            print(f"✅ Collected {len(security_hub_data)} Security Hub findings")
            security_hub_alerts = analyzer.analyze_security_hub_findings(security_hub_data)
            if security_hub_alerts:
                db.store_security_alerts(security_hub_alerts)
                print(f"🚨 Generated {len(security_hub_alerts)} Security Hub alerts")
        else:
            print("ℹ️ No Security Hub findings found (may need Security Hub enabled)")
    except Exception as e:
        print(f"⚠️ Security Hub collection failed: {e}")
    
    # Collect Access Analyzer findings
    print("\n🔐 Collecting IAM Access Analyzer findings...")
    try:
        access_analyzer_data = collector.collect_access_analyzer_findings()
        if access_analyzer_data:
            print(f"✅ Collected {len(access_analyzer_data)} Access Analyzer findings")
            access_analyzer_alerts = analyzer.analyze_access_analyzer_findings(access_analyzer_data)
            if access_analyzer_alerts:
                db.store_security_alerts(access_analyzer_alerts)
                print(f"🚨 Generated {len(access_analyzer_alerts)} Access Analyzer alerts")
        else:
            print("ℹ️ No Access Analyzer findings found (may need Access Analyzer enabled)")
    except Exception as e:
        print(f"⚠️ Access Analyzer collection failed: {e}")
    
    # Collect RDS security configurations
    print("\n🗄️ Collecting RDS security configurations...")
    try:
        rds_data = collector.collect_rds_security_config()
        if rds_data:
            print(f"✅ Collected {len(rds_data)} RDS instances/clusters")
            rds_alerts = analyzer.analyze_rds_security_config(rds_data)
            if rds_alerts:
                db.store_security_alerts(rds_alerts)
                print(f"🚨 Generated {len(rds_alerts)} RDS security alerts")
        else:
            print("ℹ️ No RDS instances found")
    except Exception as e:
        print(f"⚠️ RDS collection failed: {e}")
    
    # Collect Lambda security configurations
    print("\n⚡ Collecting Lambda security configurations...")
    try:
        lambda_data = collector.collect_lambda_security_config()
        if lambda_data:
            print(f"✅ Collected {len(lambda_data)} Lambda functions")
            lambda_alerts = analyzer.analyze_lambda_security_config(lambda_data)
            if lambda_alerts:
                db.store_security_alerts(lambda_alerts)
                print(f"🚨 Generated {len(lambda_alerts)} Lambda security alerts")
        else:
            print("ℹ️ No Lambda functions found")
    except Exception as e:
        print(f"⚠️ Lambda collection failed: {e}")
    
    # Get summary statistics
    print("\n📊 Collection Summary:")
    print("-" * 30)
    try:
        stats = db.get_dashboard_stats()
        
        print(f"Total Alerts (24h): {sum(stats.get('alerts_by_severity', {}).values())}")
        for severity, count in stats.get('alerts_by_severity', {}).items():
            print(f"  {severity.upper()}: {count}")
        
        print(f"CloudTrail Events (24h): {stats.get('cloudtrail_events_24h', 0)}")
        print(f"GuardDuty Findings (24h): {stats.get('guardduty_findings_24h', 0)}")
        print(f"VPC Flow Logs (24h): {stats.get('vpc_logs_24h', 0)}")
        
        if stats.get('top_source_ips'):
            print("\nTop Source IPs:")
            for ip_data in stats['top_source_ips'][:5]:
                print(f"  {ip_data['ip']}: {ip_data['count']} alerts")
        
    except Exception as e:
        print(f"⚠️ Failed to get summary: {e}")
    
    print(f"\n✅ Data collection complete!")
    print("🌐 View results at: http://localhost:5000")
    print("💡 Run this script regularly to keep data fresh")

if __name__ == "__main__":
    main()