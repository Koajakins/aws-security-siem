"""
AI-Powered Security Analyzer
Analyzes collected security data for threats and anomalies
"""

import os
import json
import logging
from typing import List, Dict, Any, Optional
from datetime import datetime
import openai

logger = logging.getLogger(__name__)

class SecurityAnalyzer:
    """AI-powered security analysis engine"""
    
    def __init__(self):
        """Initialize the security analyzer"""
        self.openai_client = None
        if os.getenv('OPENAI_API_KEY'):
            try:
                openai.api_key = os.getenv('OPENAI_API_KEY')
                self.openai_client = openai
                logger.info("OpenAI client initialized for AI analysis")
            except Exception as e:
                logger.warning(f"Failed to initialize OpenAI client: {e}")
        
        # Define threat patterns
        self.threat_patterns = {
            'suspicious_login': {
                'description': 'Unusual login patterns',
                'indicators': ['multiple_failed_logins', 'unusual_location', 'off_hours_access']
            },
            'privilege_escalation': {
                'description': 'Potential privilege escalation',
                'indicators': ['assume_role', 'policy_changes', 'user_creation']
            },
            'data_exfiltration': {
                'description': 'Potential data exfiltration',
                'indicators': ['large_data_transfer', 's3_download', 'unusual_api_calls']
            },
            'network_anomaly': {
                'description': 'Network traffic anomalies',
                'indicators': ['unusual_ports', 'high_traffic_volume', 'blocked_connections']
            }
        }
    
    def analyze_cloudtrail_events(self, events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Analyze CloudTrail events for security threats"""
        alerts = []
        
        for event in events:
            # Check for suspicious activities
            risk_score = 0
            indicators = []
            
            # Failed login attempts
            if event.get('event_name') in ['ConsoleLogin'] and 'Failed' in str(event.get('cloud_trail_event', '')):
                risk_score += 30
                indicators.append('failed_login')
            
            # Root account usage
            if event.get('user_name') == 'root':
                risk_score += 50
                indicators.append('root_account_usage')
            
            # Unusual API calls
            suspicious_events = [
                'CreateUser', 'DeleteUser', 'AttachUserPolicy', 'DetachUserPolicy',
                'CreateRole', 'DeleteRole', 'AssumeRole', 'GetSessionToken'
            ]
            if event.get('event_name') in suspicious_events:
                risk_score += 25
                indicators.append('privilege_management')
            
            # Off-hours access (simple check - 6 PM to 6 AM UTC)
            event_time = datetime.fromisoformat(event.get('event_time', '').replace('Z', '+00:00'))
            if event_time.hour < 6 or event_time.hour > 18:
                risk_score += 15
                indicators.append('off_hours_access')
            
            # Create alert if risk score is high enough
            if risk_score >= 40:
                alert = {
                    'alert_type': 'cloudtrail_anomaly',
                    'severity': 'high' if risk_score >= 70 else 'medium',
                    'risk_score': risk_score,
                    'event_time': event.get('event_time'),
                    'event_name': event.get('event_name'),
                    'user_name': event.get('user_name'),
                    'source_ip': event.get('source_ip'),
                    'indicators': indicators,
                    'description': f"Suspicious CloudTrail activity detected: {', '.join(indicators)}"
                }
                alerts.append(alert)
        
        logger.info(f"Generated {len(alerts)} CloudTrail alerts")
        return alerts
    
    def analyze_guardduty_findings(self, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Analyze GuardDuty findings and enhance with AI insights"""
        alerts = []
        
        for finding in findings:
            severity_map = {
                'LOW': 'low',
                'MEDIUM': 'medium', 
                'HIGH': 'high'
            }
            
            alert = {
                'alert_type': 'guardduty_finding',
                'severity': severity_map.get(str(finding.get('severity', '')).upper(), 'medium'),
                'finding_id': finding.get('finding_id'),
                'finding_type': finding.get('type'),
                'title': finding.get('title'),
                'description': finding.get('description'),
                'created_at': finding.get('created_at'),
                'updated_at': finding.get('updated_at'),
                'ai_analysis': None
            }
            
            # Add AI analysis if available
            if self.openai_client:
                try:
                    ai_analysis = self._get_ai_analysis(finding)
                    alert['ai_analysis'] = ai_analysis
                except Exception as e:
                    logger.warning(f"AI analysis failed for finding {finding.get('finding_id')}: {e}")
            
            alerts.append(alert)
        
        logger.info(f"Processed {len(alerts)} GuardDuty findings")
        return alerts
    
    def analyze_vpc_flow_logs(self, flow_logs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Analyze VPC Flow Logs for network anomalies"""
        alerts = []
        
        # Group by source IP for analysis
        ip_stats = {}
        for log in flow_logs:
            src_ip = log.get('srcaddr', '')
            if src_ip not in ip_stats:
                ip_stats[src_ip] = {
                    'total_bytes': 0,
                    'total_packets': 0,
                    'connections': 0,
                    'blocked_attempts': 0,
                    'unique_destinations': set()
                }
            
            stats = ip_stats[src_ip]
            stats['total_bytes'] += int(log.get('bytes', 0) or 0)
            stats['total_packets'] += int(log.get('packets', 0) or 0)
            stats['connections'] += 1
            
            if log.get('action') == 'REJECT':
                stats['blocked_attempts'] += 1
            
            stats['unique_destinations'].add(log.get('dstaddr', ''))
        
        # Analyze for anomalies
        for src_ip, stats in ip_stats.items():
            risk_score = 0
            indicators = []
            
            # High volume traffic
            if stats['total_bytes'] > 1000000:  # > 1MB
                risk_score += 30
                indicators.append('high_volume_traffic')
            
            # Many blocked attempts
            if stats['blocked_attempts'] > 10:
                risk_score += 40
                indicators.append('multiple_blocked_attempts')
            
            # Port scanning behavior (many unique destinations)
            if len(stats['unique_destinations']) > 20:
                risk_score += 35
                indicators.append('potential_port_scan')
            
            # Create alert if risk score is significant
            if risk_score >= 30:
                alert = {
                    'alert_type': 'network_anomaly',
                    'severity': 'high' if risk_score >= 60 else 'medium',
                    'risk_score': risk_score,
                    'source_ip': src_ip,
                    'total_bytes': stats['total_bytes'],
                    'total_connections': stats['connections'],
                    'blocked_attempts': stats['blocked_attempts'],
                    'unique_destinations': len(stats['unique_destinations']),
                    'indicators': indicators,
                    'description': f"Network anomaly detected from {src_ip}: {', '.join(indicators)}"
                }
                alerts.append(alert)
        
        logger.info(f"Generated {len(alerts)} network anomaly alerts")
        return alerts
    
    def _get_ai_analysis(self, finding: Dict[str, Any]) -> Optional[str]:
        """Get AI analysis of a security finding"""
        if not self.openai_client:
            return None
        
        try:
            prompt = f"""
            Analyze this AWS GuardDuty security finding and provide insights:
            
            Type: {finding.get('type', 'Unknown')}
            Title: {finding.get('title', 'Unknown')}
            Description: {finding.get('description', 'No description')}
            Severity: {finding.get('severity', 'Unknown')}
            
            Please provide:
            1. Risk assessment
            2. Potential impact
            3. Recommended actions
            4. Related threat indicators to watch for
            
            Keep the response concise and actionable.
            """
            
            response = self.openai_client.ChatCompletion.create(
                model="gpt-3.5-turbo",
                messages=[{"role": "user", "content": prompt}],
                max_tokens=300,
                temperature=0.3
            )
            
            return response.choices[0].message.content.strip()
            
        except Exception as e:
            logger.error(f"AI analysis failed: {e}")
            return None
    
    def correlate_alerts(self, all_alerts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Correlate alerts to identify potential attack campaigns"""
        correlated_alerts = []
        
        # Group alerts by time windows and common indicators
        time_window_minutes = 30
        
        # Simple correlation by IP address and time proximity
        ip_groups = {}
        for alert in all_alerts:
            ip = alert.get('source_ip') or alert.get('source_ip', 'unknown')
            if ip not in ip_groups:
                ip_groups[ip] = []
            ip_groups[ip].append(alert)
        
        for ip, alerts in ip_groups.items():
            if len(alerts) > 1:  # Multiple alerts from same IP
                correlated_alert = {
                    'alert_type': 'correlated_campaign',
                    'severity': 'high',
                    'source_ip': ip,
                    'alert_count': len(alerts),
                    'time_span': self._calculate_time_span(alerts),
                    'related_alerts': [a.get('alert_type') for a in alerts],
                    'description': f"Potential attack campaign detected from {ip} with {len(alerts)} related alerts"
                }
                correlated_alerts.append(correlated_alert)
        
        logger.info(f"Generated {len(correlated_alerts)} correlated alerts")
        return correlated_alerts
    
    def analyze_security_groups(self, security_groups: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Analyze Security Groups for misconfigurations"""
        alerts = []
        
        for sg in security_groups:
            risk_score = 0
            indicators = []
            
            # Check for overly permissive rules
            risky_rules = sg.get('risky_rules', [])
            if risky_rules:
                risk_score += len(risky_rules) * 25
                indicators.append('open_to_internet')
                
                # Check for particularly dangerous ports
                for rule in risky_rules:
                    if rule.get('from_port') == 22:  # SSH
                        risk_score += 30
                        indicators.append('ssh_open_to_internet')
                    elif rule.get('from_port') == 3389:  # RDP
                        risk_score += 35
                        indicators.append('rdp_open_to_internet')
                    elif rule.get('from_port') == 80 or rule.get('from_port') == 443:
                        risk_score += 10  # Less risky for web services
            
            if risk_score >= 25:
                alert = {
                    'alert_type': 'security_group_misconfiguration',
                    'severity': 'high' if risk_score >= 60 else 'medium',
                    'risk_score': risk_score,
                    'group_id': sg.get('group_id'),
                    'group_name': sg.get('group_name'),
                    'vpc_id': sg.get('vpc_id'),
                    'risky_rules_count': len(risky_rules),
                    'indicators': indicators,
                    'description': f"Security Group {sg.get('group_name')} has {len(risky_rules)} overly permissive rules"
                }
                alerts.append(alert)
        
        logger.info(f"Generated {len(alerts)} Security Group alerts")
        return alerts
    
    def analyze_iam_data(self, iam_data: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Analyze IAM users and policies for security issues"""
        alerts = []
        
        for user in iam_data:
            risk_score = 0
            indicators = []
            
            # Check for admin access
            if user.get('has_admin_access'):
                risk_score += 40
                indicators.append('admin_access')
            
            # Check for unused accounts (no recent activity)
            if not user.get('last_used'):
                risk_score += 20
                indicators.append('unused_account')
            
            # Check for too many policies
            total_policies = len(user.get('attached_policies', [])) + len(user.get('inline_policies', []))
            if total_policies > 10:
                risk_score += 15
                indicators.append('excessive_policies')
            
            # Check account age vs usage
            created_date = user.get('created_date')
            if created_date and not user.get('last_used'):
                from datetime import datetime
                created = datetime.fromisoformat(created_date.replace('Z', '+00:00'))
                days_old = (datetime.utcnow().replace(tzinfo=created.tzinfo) - created).days
                if days_old > 30:  # Account older than 30 days but never used
                    risk_score += 25
                    indicators.append('stale_account')
            
            if risk_score >= 30:
                alert = {
                    'alert_type': 'iam_security_issue',
                    'severity': 'high' if risk_score >= 60 else 'medium',
                    'risk_score': risk_score,
                    'username': user.get('username'),
                    'user_id': user.get('user_id'),
                    'has_admin_access': user.get('has_admin_access'),
                    'policies_count': total_policies,
                    'indicators': indicators,
                    'description': f"IAM user {user.get('username')} has security concerns: {', '.join(indicators)}"
                }
                alerts.append(alert)
        
        logger.info(f"Generated {len(alerts)} IAM alerts")
        return alerts
    
    def analyze_s3_data(self, s3_data: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Analyze S3 bucket configurations for security issues"""
        alerts = []
        
        for bucket in s3_data:
            risk_score = 0
            indicators = []
            
            # Check if bucket is potentially public
            if bucket.get('is_potentially_public'):
                risk_score += 50
                indicators.append('potentially_public')
            
            # Check if bucket has no policy (might be relying on ACLs)
            if not bucket.get('has_policy'):
                risk_score += 20
                indicators.append('no_bucket_policy')
            
            # Check public access block configuration
            pab = bucket.get('public_access_block', {})
            if not pab.get('BlockPublicAcls', True):
                risk_score += 25
                indicators.append('public_acls_allowed')
            
            if not pab.get('BlockPublicPolicy', True):
                risk_score += 30
                indicators.append('public_policy_allowed')
            
            if risk_score >= 25:
                alert = {
                    'alert_type': 's3_security_issue',
                    'severity': 'high' if risk_score >= 60 else 'medium',
                    'risk_score': risk_score,
                    'bucket_name': bucket.get('bucket_name'),
                    'is_potentially_public': bucket.get('is_potentially_public'),
                    'has_policy': bucket.get('has_policy'),
                    'indicators': indicators,
                    'description': f"S3 bucket {bucket.get('bucket_name')} has security concerns: {', '.join(indicators)}"
                }
                alerts.append(alert)
        
        logger.info(f"Generated {len(alerts)} S3 alerts")
        return alerts
    
    def analyze_config_compliance(self, config_data: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Analyze AWS Config compliance data"""
        alerts = []
        
        for item in config_data:
            if item.get('type') == 'compliance_summary':
                non_compliant = item.get('non_compliant_count', 0)
                if non_compliant > 0:
                    risk_score = min(non_compliant * 10, 100)
                    alert = {
                        'alert_type': 'config_compliance_issue',
                        'severity': 'high' if non_compliant > 10 else 'medium',
                        'risk_score': risk_score,
                        'non_compliant_count': non_compliant,
                        'compliant_count': item.get('compliant_count', 0),
                        'description': f"AWS Config found {non_compliant} non-compliant resources"
                    }
                    alerts.append(alert)
            
            elif item.get('type') == 'non_compliant_rule':
                risk_score = item.get('non_compliant_resources', 0) * 15
                if risk_score >= 30:
                    alert = {
                        'alert_type': 'config_rule_violation',
                        'severity': 'high' if risk_score >= 60 else 'medium',
                        'risk_score': risk_score,
                        'rule_name': item.get('rule_name'),
                        'non_compliant_resources': item.get('non_compliant_resources'),
                        'description': f"Config rule '{item.get('rule_name')}' has {item.get('non_compliant_resources')} non-compliant resources"
                    }
                    alerts.append(alert)
        
        logger.info(f"Generated {len(alerts)} Config compliance alerts")
        return alerts
    
    def analyze_inspector_findings(self, inspector_data: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Analyze Amazon Inspector findings"""
        alerts = []
        
        severity_scores = {
            'CRITICAL': 90,
            'HIGH': 70,
            'MEDIUM': 50,
            'LOW': 30,
            'INFORMATIONAL': 10
        }
        
        for finding in inspector_data:
            severity = finding.get('severity', 'MEDIUM')
            risk_score = severity_scores.get(severity, 50)
            
            if risk_score >= 30:
                alert = {
                    'alert_type': 'inspector_vulnerability',
                    'severity': 'high' if risk_score >= 70 else 'medium' if risk_score >= 50 else 'low',
                    'risk_score': risk_score,
                    'finding_arn': finding.get('finding_arn'),
                    'inspector_severity': severity,
                    'title': finding.get('title'),
                    'finding_type': finding.get('type'),
                    'first_observed': finding.get('first_observed'),
                    'description': f"Inspector vulnerability: {finding.get('title')} (Severity: {severity})"
                }
                alerts.append(alert)
        
        logger.info(f"Generated {len(alerts)} Inspector alerts")
        return alerts
    
    def analyze_security_hub_findings(self, security_hub_data: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Analyze Security Hub findings"""
        alerts = []
        
        for finding in security_hub_data:
            severity_score = finding.get('severity_score', 50)
            severity_label = finding.get('severity', 'MEDIUM')
            
            if severity_score >= 30:
                alert = {
                    'alert_type': 'security_hub_finding',
                    'severity': 'high' if severity_score >= 70 else 'medium' if severity_score >= 50 else 'low',
                    'risk_score': severity_score,
                    'finding_id': finding.get('finding_id'),
                    'product_arn': finding.get('product_arn'),
                    'generator_id': finding.get('generator_id'),
                    'severity_label': severity_label,
                    'compliance_status': finding.get('compliance_status'),
                    'workflow_status': finding.get('workflow_status'),
                    'title': finding.get('title'),
                    'description': f"Security Hub finding: {finding.get('title')} (Severity: {severity_label})"
                }
                alerts.append(alert)
        
        logger.info(f"Generated {len(alerts)} Security Hub alerts")
        return alerts
    
    def analyze_access_analyzer_findings(self, access_analyzer_data: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Analyze IAM Access Analyzer findings"""
        alerts = []
        
        for finding in access_analyzer_data:
            risk_score = 60 if finding.get('is_public') else 40
            
            alert = {
                'alert_type': 'access_analyzer_finding',
                'severity': 'high' if finding.get('is_public') else 'medium',
                'risk_score': risk_score,
                'finding_id': finding.get('finding_id'),
                'analyzer_name': finding.get('analyzer_name'),
                'resource_type': finding.get('resource_type'),
                'resource_arn': finding.get('resource_arn'),
                'is_public': finding.get('is_public'),
                'status': finding.get('status'),
                'description': f"Access Analyzer found {'public' if finding.get('is_public') else 'external'} access to {finding.get('resource_type')}"
            }
            alerts.append(alert)
        
        logger.info(f"Generated {len(alerts)} Access Analyzer alerts")
        return alerts
    
    def analyze_rds_security_config(self, rds_data: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Analyze RDS security configurations"""
        alerts = []
        
        for db in rds_data:
            risk_score = 0
            indicators = []
            
            # Check if database is publicly accessible
            if db.get('is_public'):
                risk_score += 60
                indicators.append('publicly_accessible')
            
            # Check if encryption is disabled
            if not db.get('is_encrypted'):
                risk_score += 40
                indicators.append('unencrypted_storage')
            
            # Check backup retention
            backup_retention = db.get('backup_retention_period', 0)
            if backup_retention < 7:
                risk_score += 25
                indicators.append('insufficient_backup_retention')
            
            # Check Multi-AZ
            if not db.get('multi_az') and 'db_cluster_identifier' not in db:  # Clusters handle AZ differently
                risk_score += 15
                indicators.append('single_az_deployment')
            
            if risk_score >= 30:
                db_identifier = db.get('db_instance_identifier') or db.get('db_cluster_identifier')
                alert = {
                    'alert_type': 'rds_security_issue',
                    'severity': 'high' if risk_score >= 70 else 'medium',
                    'risk_score': risk_score,
                    'db_identifier': db_identifier,
                    'engine': db.get('engine'),
                    'is_public': db.get('is_public'),
                    'is_encrypted': db.get('is_encrypted'),
                    'backup_retention_period': backup_retention,
                    'indicators': indicators,
                    'description': f"RDS database {db_identifier} has security concerns: {', '.join(indicators)}"
                }
                alerts.append(alert)
        
        logger.info(f"Generated {len(alerts)} RDS security alerts")
        return alerts
    
    def analyze_lambda_security_config(self, lambda_data: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Analyze Lambda security configurations"""
        alerts = []
        
        for func in lambda_data:
            risk_score = 0
            indicators = []
            
            # Check if function has a resource policy (could be overly permissive)
            if func.get('has_resource_policy'):
                risk_score += 20
                indicators.append('has_resource_policy')
            
            # Check if function is not in VPC (less secure for some use cases)
            if not func.get('is_in_vpc'):
                risk_score += 15
                indicators.append('not_in_vpc')
            
            # Check for environment variables (potential secrets exposure)
            env_vars = json.loads(func.get('environment_variables', '[]'))
            if env_vars:
                # Look for potential secrets in variable names
                secret_indicators = ['password', 'secret', 'key', 'token', 'credential']
                for var in env_vars:
                    if any(indicator in var.lower() for indicator in secret_indicators):
                        risk_score += 25
                        indicators.append('potential_secrets_in_env')
                        break
            
            # Check if function doesn't use KMS encryption
            if not func.get('kms_key_arn'):
                risk_score += 10
                indicators.append('no_kms_encryption')
            
            # Check for overly permissive timeout
            timeout = func.get('timeout', 0)
            if timeout > 300:  # 5 minutes
                risk_score += 10
                indicators.append('long_timeout')
            
            if risk_score >= 25:
                alert = {
                    'alert_type': 'lambda_security_issue',
                    'severity': 'high' if risk_score >= 60 else 'medium',
                    'risk_score': risk_score,
                    'function_name': func.get('function_name'),
                    'function_arn': func.get('function_arn'),
                    'runtime': func.get('runtime'),
                    'is_in_vpc': func.get('is_in_vpc'),
                    'has_resource_policy': func.get('has_resource_policy'),
                    'timeout': timeout,
                    'indicators': indicators,
                    'description': f"Lambda function {func.get('function_name')} has security concerns: {', '.join(indicators)}"
                }
                alerts.append(alert)
        
        logger.info(f"Generated {len(alerts)} Lambda security alerts")
        return alerts
    
    def _calculate_time_span(self, alerts: List[Dict[str, Any]]) -> str:
        """Calculate time span between first and last alert"""
        times = []
        for alert in alerts:
            time_field = alert.get('event_time') or alert.get('created_at') or alert.get('timestamp')
            if time_field:
                try:
                    times.append(datetime.fromisoformat(time_field.replace('Z', '+00:00')))
                except:
                    continue
        
        if len(times) >= 2:
            time_span = max(times) - min(times)
            return str(time_span)
        return "Unknown"