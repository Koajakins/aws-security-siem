"""
AWS Data Collector
Fetches security-relevant data from AWS services
"""

import os
import boto3
import json
import logging
from datetime import datetime, timedelta
from typing import List, Dict, Any

logger = logging.getLogger(__name__)

class AWSCollector:
    """Collects security data from AWS services"""
    
    def __init__(self):
        """Initialize AWS clients using EC2 instance profile or default credentials"""
        try:
            # Use default boto3 session (works with EC2 instance profiles, environment variables, etc.)
            session = boto3.Session()
            
            self.cloudtrail = session.client('cloudtrail')
            self.ec2 = session.client('ec2')
            self.guardduty = session.client('guardduty')
            self.logs = session.client('logs')
            self.iam = session.client('iam')
            self.s3 = session.client('s3')
            self.config = session.client('config')
            self.inspector = session.client('inspector2')
            self.securityhub = session.client('securityhub')
            self.access_analyzer = session.client('accessanalyzer')
            self.ssm = session.client('ssm')
            self.rds = session.client('rds')
            self.lambda_client = session.client('lambda')
            self.demo_mode = False
            
            # Test connection and log current identity
            caller_identity = session.client('sts').get_caller_identity()
            logger.info(f"AWS clients initialized successfully")
            logger.info(f"Account: {caller_identity.get('Account')}")
            logger.info(f"Identity: {caller_identity.get('Arn')}")
            
        except Exception as e:
            logger.warning(f"AWS clients not available (demo mode): {e}")
            self.cloudtrail = None
            self.ec2 = None
            self.guardduty = None
            self.logs = None
            self.iam = None
            self.s3 = None
            self.config = None
            self.inspector = None
            self.securityhub = None
            self.access_analyzer = None
            self.ssm = None
            self.rds = None
            self.lambda_client = None
            self.demo_mode = True
    
    def collect_cloudtrail_events(self, hours_back: int = 24) -> List[Dict[str, Any]]:
        """Collect CloudTrail events from the last N hours"""
        if self.demo_mode:
            logger.info("Demo mode: Skipping CloudTrail collection")
            return []
        
        try:
            end_time = datetime.utcnow()
            start_time = end_time - timedelta(hours=hours_back)
            
            logger.info(f"Collecting CloudTrail events from {start_time} to {end_time}")
            
            response = self.cloudtrail.lookup_events(
                StartTime=start_time,
                EndTime=end_time,
                MaxResults=50  # Changed from MaxItems to MaxResults
            )
            
            events = []
            for event in response.get('Events', []):
                events.append({
                    'event_time': event.get('EventTime').isoformat(),
                    'event_name': event.get('EventName'),
                    'user_name': event.get('Username'),
                    'source_ip': event.get('SourceIPAddress'),
                    'user_agent': event.get('UserAgent'),
                    'aws_region': event.get('AwsRegion'),
                    'event_source': event.get('EventSource'),
                    'resources': json.dumps(event.get('Resources', [])),
                    'cloud_trail_event': json.dumps(event.get('CloudTrailEvent', {}))
                })
            
            logger.info(f"Collected {len(events)} CloudTrail events")
            return events
            
        except Exception as e:
            logger.error(f"Failed to collect CloudTrail events: {e}")
            return []
    
    def collect_guardduty_findings(self) -> List[Dict[str, Any]]:
        """Collect GuardDuty findings"""
        if self.demo_mode:
            logger.info("Demo mode: Skipping GuardDuty collection")
            return []
        
        try:
            # Get detector IDs
            detectors = self.guardduty.list_detectors()
            findings = []
            
            for detector_id in detectors.get('DetectorIds', []):
                # Get finding IDs
                finding_ids = self.guardduty.list_findings(
                    DetectorId=detector_id,
                    MaxResults=50  # Reduced from 100
                )
                
                if finding_ids.get('FindingIds'):
                    # Get finding details
                    finding_details = self.guardduty.get_findings(
                        DetectorId=detector_id,
                        FindingIds=finding_ids['FindingIds']
                    )
                    
                    for finding in finding_details.get('Findings', []):
                        findings.append({
                            'finding_id': finding.get('Id'),
                            'detector_id': detector_id,
                            'type': finding.get('Type'),
                            'severity': finding.get('Severity'),
                            'title': finding.get('Title'),
                            'description': finding.get('Description'),
                            'created_at': finding.get('CreatedAt'),
                            'updated_at': finding.get('UpdatedAt'),
                            'service': json.dumps(finding.get('Service', {})),
                            'resource': json.dumps(finding.get('Resource', {}))
                        })
            
            logger.info(f"Collected {len(findings)} GuardDuty findings")
            return findings
            
        except Exception as e:
            logger.error(f"Failed to collect GuardDuty findings: {e}")
            return []
    
    def collect_vpc_flow_logs(self, log_group_name: str = None) -> List[Dict[str, Any]]:
        """Collect VPC Flow Logs from CloudWatch Logs"""
        if self.demo_mode:
            logger.info("Demo mode: Skipping VPC Flow Logs collection")
            return []
        
        try:
            if not log_group_name:
                # List available log groups and find VPC flow logs
                log_groups = self.logs.describe_log_groups()
                vpc_log_groups = [
                    lg['logGroupName'] for lg in log_groups.get('logGroups', [])
                    if 'vpc-flow-logs' in lg['logGroupName'].lower()
                ]
                if not vpc_log_groups:
                    logger.warning("No VPC Flow Log groups found")
                    return []
                log_group_name = vpc_log_groups[0]
            
            # Get recent log events
            end_time = int(datetime.utcnow().timestamp() * 1000)
            start_time = int((datetime.utcnow() - timedelta(hours=1)).timestamp() * 1000)
            
            response = self.logs.filter_log_events(
                logGroupName=log_group_name,
                startTime=start_time,
                endTime=end_time,
                limit=1000
            )
            
            flow_logs = []
            for event in response.get('events', []):
                message = event.get('message', '')
                if message and not message.startswith('version'):
                    # Parse VPC Flow Log format
                    fields = message.split(' ')
                    if len(fields) >= 14:
                        flow_logs.append({
                            'timestamp': datetime.fromtimestamp(event.get('timestamp', 0) / 1000).isoformat(),
                            'account_id': fields[0] if len(fields) > 0 else '',
                            'interface_id': fields[1] if len(fields) > 1 else '',
                            'srcaddr': fields[2] if len(fields) > 2 else '',
                            'dstaddr': fields[3] if len(fields) > 3 else '',
                            'srcport': fields[4] if len(fields) > 4 else '',
                            'dstport': fields[5] if len(fields) > 5 else '',
                            'protocol': fields[6] if len(fields) > 6 else '',
                            'packets': fields[7] if len(fields) > 7 else '',
                            'bytes': fields[8] if len(fields) > 8 else '',
                            'start': fields[9] if len(fields) > 9 else '',
                            'end': fields[10] if len(fields) > 10 else '',
                            'action': fields[11] if len(fields) > 11 else '',
                            'flow_log_status': fields[12] if len(fields) > 12 else ''
                        })
            
            logger.info(f"Collected {len(flow_logs)} VPC Flow Log entries")
            return flow_logs
            
        except Exception as e:
            logger.error(f"Failed to collect VPC Flow Logs: {e}")
            return []
    
    def collect_security_groups(self) -> List[Dict[str, Any]]:
        """Collect Security Group configurations for analysis"""
        if self.demo_mode:
            logger.info("Demo mode: Skipping Security Groups collection")
            return []
        
        try:
            response = self.ec2.describe_security_groups()
            security_groups = []
            
            for sg in response.get('SecurityGroups', []):
                # Check for overly permissive rules
                risky_rules = []
                for rule in sg.get('IpPermissions', []):
                    for ip_range in rule.get('IpRanges', []):
                        if ip_range.get('CidrIp') == '0.0.0.0/0':
                            risky_rules.append({
                                'protocol': rule.get('IpProtocol'),
                                'from_port': rule.get('FromPort'),
                                'to_port': rule.get('ToPort'),
                                'cidr': ip_range.get('CidrIp')
                            })
                
                security_groups.append({
                    'group_id': sg.get('GroupId'),
                    'group_name': sg.get('GroupName'),
                    'description': sg.get('Description'),
                    'vpc_id': sg.get('VpcId'),
                    'risky_rules': risky_rules,
                    'rules_count': len(sg.get('IpPermissions', [])),
                    'collected_at': datetime.utcnow().isoformat()
                })
            
            logger.info(f"Collected {len(security_groups)} Security Groups")
            return security_groups
            
        except Exception as e:
            logger.error(f"Failed to collect Security Groups: {e}")
            return []
    
    def collect_iam_users_and_policies(self) -> List[Dict[str, Any]]:
        """Collect IAM users and their attached policies"""
        if self.demo_mode:
            logger.info("Demo mode: Skipping IAM collection")
            return []
        
        try:
            users_response = self.iam.list_users()
            iam_data = []
            
            for user in users_response.get('Users', []):
                username = user.get('UserName')
                
                # Get attached policies
                attached_policies = self.iam.list_attached_user_policies(UserName=username)
                inline_policies = self.iam.list_user_policies(UserName=username)
                
                # Get groups
                try:
                    groups = self.iam.get_groups_for_user(UserName=username)
                except AttributeError:
                    # Fallback method
                    groups = {'Groups': []}
                
                # Check for admin access
                has_admin_access = False
                policy_names = []
                
                for policy in attached_policies.get('AttachedPolicies', []):
                    policy_names.append(policy.get('PolicyName'))
                    if 'Admin' in policy.get('PolicyName', '') or policy.get('PolicyArn', '').endswith('AdministratorAccess'):
                        has_admin_access = True
                
                iam_data.append({
                    'username': username,
                    'user_id': user.get('UserId'),
                    'created_date': user.get('CreateDate').isoformat() if user.get('CreateDate') else None,
                    'last_used': user.get('PasswordLastUsed').isoformat() if user.get('PasswordLastUsed') else None,
                    'attached_policies': policy_names,
                    'inline_policies': inline_policies.get('PolicyNames', []),
                    'groups': [g.get('GroupName') for g in groups.get('Groups', [])],
                    'has_admin_access': has_admin_access,
                    'collected_at': datetime.utcnow().isoformat()
                })
            
            logger.info(f"Collected {len(iam_data)} IAM users")
            return iam_data
            
        except Exception as e:
            logger.error(f"Failed to collect IAM data: {e}")
            return []
    
    def collect_s3_bucket_policies(self) -> List[Dict[str, Any]]:
        """Collect S3 bucket configurations and policies"""
        if self.demo_mode:
            logger.info("Demo mode: Skipping S3 collection")
            return []
        
        try:
            buckets_response = self.s3.list_buckets()
            s3_data = []
            
            for bucket in buckets_response.get('Buckets', []):
                bucket_name = bucket.get('Name')
                
                try:
                    # Get bucket policy
                    try:
                        policy_response = self.s3.get_bucket_policy(Bucket=bucket_name)
                        bucket_policy = policy_response.get('Policy')
                        has_policy = True
                    except Exception as policy_error:
                        if 'NoSuchBucketPolicy' in str(policy_error) or 'does not have a bucket policy' in str(policy_error):
                            bucket_policy = None
                            has_policy = False
                        else:
                            raise policy_error
                    
                    # Get public access block
                    try:
                        pab_response = self.s3.get_public_access_block(Bucket=bucket_name)
                        public_access_block = pab_response.get('PublicAccessBlockConfiguration', {})
                    except:
                        public_access_block = {}
                    
                    # Check if bucket is potentially public
                    is_potentially_public = (
                        not public_access_block.get('BlockPublicAcls', True) or
                        not public_access_block.get('BlockPublicPolicy', True) or
                        not public_access_block.get('IgnorePublicAcls', True) or
                        not public_access_block.get('RestrictPublicBuckets', True)
                    )
                    
                    s3_data.append({
                        'bucket_name': bucket_name,
                        'created_date': bucket.get('CreationDate').isoformat() if bucket.get('CreationDate') else None,
                        'has_policy': has_policy,
                        'bucket_policy': bucket_policy,
                        'public_access_block': public_access_block,
                        'is_potentially_public': is_potentially_public,
                        'collected_at': datetime.utcnow().isoformat()
                    })
                    
                except Exception as bucket_error:
                    logger.warning(f"Failed to collect data for bucket {bucket_name}: {bucket_error}")
                    continue
            
            logger.info(f"Collected {len(s3_data)} S3 buckets")
            return s3_data
            
        except Exception as e:
            logger.error(f"Failed to collect S3 data: {e}")
            return []
    
    def collect_config_compliance(self) -> List[Dict[str, Any]]:
        """Collect AWS Config compliance data"""
        if self.demo_mode:
            logger.info("Demo mode: Skipping Config collection")
            return []
        
        try:
            # Get compliance summary
            compliance_summary = self.config.get_compliance_summary_by_config_rule()
            
            # Get detailed compliance results
            compliance_details = self.config.get_compliance_details_by_config_rule()
            
            config_data = []
            
            # Process compliance summary
            summary = compliance_summary.get('ComplianceSummary', {})
            config_data.append({
                'type': 'compliance_summary',
                'compliant_count': summary.get('ComplianceByConfigRule', {}).get('COMPLIANT', 0),
                'non_compliant_count': summary.get('ComplianceByConfigRule', {}).get('NON_COMPLIANT', 0),
                'insufficient_data_count': summary.get('ComplianceByConfigRule', {}).get('INSUFFICIENT_DATA', 0),
                'collected_at': datetime.utcnow().isoformat()
            })
            
            # Get non-compliant resources
            non_compliant_rules = []
            try:
                rules_response = self.config.describe_config_rules()
                for rule in rules_response.get('ConfigRules', []):
                    rule_name = rule.get('ConfigRuleName')
                    compliance = self.config.get_compliance_details_by_config_rule(
                        ConfigRuleName=rule_name,
                        ComplianceTypes=['NON_COMPLIANT']
                    )
                    
                    if compliance.get('EvaluationResults'):
                        non_compliant_rules.append({
                            'rule_name': rule_name,
                            'rule_description': rule.get('Description', ''),
                            'non_compliant_resources': len(compliance.get('EvaluationResults', [])),
                            'source': rule.get('Source', {}).get('Owner', 'Unknown')
                        })
            except Exception as rule_error:
                logger.warning(f"Failed to get detailed rule compliance: {rule_error}")
            
            config_data.extend([{
                'type': 'non_compliant_rule',
                **rule_data,
                'collected_at': datetime.utcnow().isoformat()
            } for rule_data in non_compliant_rules])
            
            logger.info(f"Collected {len(config_data)} Config compliance items")
            return config_data
            
        except Exception as e:
            logger.error(f"Failed to collect Config data: {e}")
            return []
    
    def collect_inspector_findings(self) -> List[Dict[str, Any]]:
        """Collect Amazon Inspector security findings"""
        if self.demo_mode:
            logger.info("Demo mode: Skipping Inspector collection")
            return []
        
        try:
            # List findings
            findings_response = self.inspector.list_findings(
                maxResults=100,
                filterCriteria={
                    'findingStatus': [
                        {'comparison': 'EQUALS', 'value': 'ACTIVE'}
                    ]
                }
            )
            
            inspector_data = []
            
            if findings_response.get('findings'):
                # Get detailed findings
                detailed_findings = self.inspector.batch_get_findings(
                    findingArns=findings_response['findings']
                )
                
                for finding in detailed_findings.get('findings', []):
                    inspector_data.append({
                        'finding_arn': finding.get('findingArn'),
                        'severity': finding.get('severity'),
                        'status': finding.get('status'),
                        'title': finding.get('title'),
                        'description': finding.get('description'),
                        'type': finding.get('type'),
                        'first_observed': finding.get('firstObservedAt').isoformat() if finding.get('firstObservedAt') else None,
                        'last_observed': finding.get('lastObservedAt').isoformat() if finding.get('lastObservedAt') else None,
                        'resources': json.dumps(finding.get('resources', [])),
                        'package_vulnerability_details': json.dumps(finding.get('packageVulnerabilityDetails', {})),
                        'collected_at': datetime.utcnow().isoformat()
                    })
            
            logger.info(f"Collected {len(inspector_data)} Inspector findings")
            return inspector_data
            
        except Exception as e:
            logger.error(f"Failed to collect Inspector data: {e}")
            return []
    
    def collect_security_hub_findings(self) -> List[Dict[str, Any]]:
        """Collect AWS Security Hub findings"""
        if self.demo_mode:
            logger.info("Demo mode: Skipping Security Hub collection")
            return []
        
        try:
            # Get Security Hub findings
            findings_response = self.securityhub.get_findings(
                Filters={
                    'RecordState': [{'Value': 'ACTIVE', 'Comparison': 'EQUALS'}],
                    'WorkflowStatus': [{'Value': 'NEW', 'Comparison': 'EQUALS'}]
                },
                MaxResults=100
            )
            
            security_hub_data = []
            
            for finding in findings_response.get('Findings', []):
                security_hub_data.append({
                    'finding_id': finding.get('Id'),
                    'product_arn': finding.get('ProductArn'),
                    'generator_id': finding.get('GeneratorId'),
                    'aws_account_id': finding.get('AwsAccountId'),
                    'severity': finding.get('Severity', {}).get('Label'),
                    'severity_score': finding.get('Severity', {}).get('Normalized'),
                    'title': finding.get('Title'),
                    'description': finding.get('Description'),
                    'compliance_status': finding.get('Compliance', {}).get('Status'),
                    'workflow_status': finding.get('Workflow', {}).get('Status'),
                    'record_state': finding.get('RecordState'),
                    'created_at': finding.get('CreatedAt'),
                    'updated_at': finding.get('UpdatedAt'),
                    'resources': json.dumps(finding.get('Resources', [])),
                    'collected_at': datetime.utcnow().isoformat()
                })
            
            logger.info(f"Collected {len(security_hub_data)} Security Hub findings")
            return security_hub_data
            
        except Exception as e:
            logger.error(f"Failed to collect Security Hub data: {e}")
            return []
    
    def collect_access_analyzer_findings(self) -> List[Dict[str, Any]]:
        """Collect IAM Access Analyzer findings"""
        if self.demo_mode:
            logger.info("Demo mode: Skipping Access Analyzer collection")
            return []
        
        try:
            # List analyzers first
            analyzers_response = self.access_analyzer.list_analyzers()
            
            access_analyzer_data = []
            
            for analyzer in analyzers_response.get('analyzers', []):
                analyzer_arn = analyzer.get('arn')
                
                # Get findings for this analyzer
                findings_response = self.access_analyzer.list_findings(
                    analyzerArn=analyzer_arn,
                    maxResults=100
                )
                
                for finding in findings_response.get('findings', []):
                    access_analyzer_data.append({
                        'analyzer_arn': analyzer_arn,
                        'analyzer_name': analyzer.get('name'),
                        'finding_id': finding.get('id'),
                        'status': finding.get('status'),
                        'resource_type': finding.get('resourceType'),
                        'resource_arn': finding.get('resource'),
                        'condition': json.dumps(finding.get('condition', {})),
                        'action': json.dumps(finding.get('action', [])),
                        'principal': json.dumps(finding.get('principal', {})),
                        'is_public': finding.get('isPublic', False),
                        'created_at': finding.get('createdAt').isoformat() if finding.get('createdAt') else None,
                        'analyzed_at': finding.get('analyzedAt').isoformat() if finding.get('analyzedAt') else None,
                        'collected_at': datetime.utcnow().isoformat()
                    })
            
            logger.info(f"Collected {len(access_analyzer_data)} Access Analyzer findings")
            return access_analyzer_data
            
        except Exception as e:
            logger.error(f"Failed to collect Access Analyzer data: {e}")
            return []
    
    def collect_rds_security_config(self) -> List[Dict[str, Any]]:
        """Collect RDS security configurations"""
        if self.demo_mode:
            logger.info("Demo mode: Skipping RDS collection")
            return []
        
        try:
            # Get RDS instances
            instances_response = self.rds.describe_db_instances()
            
            rds_data = []
            
            for instance in instances_response.get('DBInstances', []):
                # Check security configurations
                is_public = instance.get('PubliclyAccessible', False)
                is_encrypted = instance.get('StorageEncrypted', False)
                backup_retention = instance.get('BackupRetentionPeriod', 0)
                multi_az = instance.get('MultiAZ', False)
                
                # Get security groups
                vpc_security_groups = [sg.get('VpcSecurityGroupId') for sg in instance.get('VpcSecurityGroups', [])]
                
                rds_data.append({
                    'db_instance_identifier': instance.get('DBInstanceIdentifier'),
                    'db_instance_class': instance.get('DBInstanceClass'),
                    'engine': instance.get('Engine'),
                    'engine_version': instance.get('EngineVersion'),
                    'is_public': is_public,
                    'is_encrypted': is_encrypted,
                    'backup_retention_period': backup_retention,
                    'multi_az': multi_az,
                    'vpc_security_groups': json.dumps(vpc_security_groups),
                    'db_subnet_group': instance.get('DBSubnetGroup', {}).get('DBSubnetGroupName'),
                    'availability_zone': instance.get('AvailabilityZone'),
                    'instance_create_time': instance.get('InstanceCreateTime').isoformat() if instance.get('InstanceCreateTime') else None,
                    'collected_at': datetime.utcnow().isoformat()
                })
            
            # Get RDS clusters (Aurora)
            try:
                clusters_response = self.rds.describe_db_clusters()
                
                for cluster in clusters_response.get('DBClusters', []):
                    is_encrypted = cluster.get('StorageEncrypted', False)
                    backup_retention = cluster.get('BackupRetentionPeriod', 0)
                    
                    rds_data.append({
                        'db_cluster_identifier': cluster.get('DBClusterIdentifier'),
                        'engine': cluster.get('Engine'),
                        'engine_version': cluster.get('EngineVersion'),
                        'is_encrypted': is_encrypted,
                        'backup_retention_period': backup_retention,
                        'vpc_security_groups': json.dumps([sg.get('VpcSecurityGroupId') for sg in cluster.get('VpcSecurityGroups', [])]),
                        'db_subnet_group': cluster.get('DBSubnetGroup'),
                        'availability_zones': json.dumps(cluster.get('AvailabilityZones', [])),
                        'cluster_create_time': cluster.get('ClusterCreateTime').isoformat() if cluster.get('ClusterCreateTime') else None,
                        'collected_at': datetime.utcnow().isoformat()
                    })
            except Exception as cluster_error:
                logger.warning(f"Failed to collect RDS clusters: {cluster_error}")
            
            logger.info(f"Collected {len(rds_data)} RDS instances/clusters")
            return rds_data
            
        except Exception as e:
            logger.error(f"Failed to collect RDS data: {e}")
            return []
    
    def collect_lambda_security_config(self) -> List[Dict[str, Any]]:
        """Collect Lambda function security configurations"""
        if self.demo_mode:
            logger.info("Demo mode: Skipping Lambda collection")
            return []
        
        try:
            # List Lambda functions
            functions_response = self.lambda_client.list_functions(MaxItems=100)
            
            lambda_data = []
            
            for function in functions_response.get('Functions', []):
                function_name = function.get('FunctionName')
                
                # Get function configuration
                try:
                    config_response = self.lambda_client.get_function_configuration(
                        FunctionName=function_name
                    )
                    
                    # Get function policy (if exists)
                    try:
                        policy_response = self.lambda_client.get_policy(FunctionName=function_name)
                        has_resource_policy = True
                        policy_document = policy_response.get('Policy')
                    except self.lambda_client.exceptions.ResourceNotFoundException:
                        has_resource_policy = False
                        policy_document = None
                    except Exception:
                        has_resource_policy = False
                        policy_document = None
                    
                    # Check VPC configuration
                    vpc_config = config_response.get('VpcConfig', {})
                    is_in_vpc = bool(vpc_config.get('VpcId'))
                    
                    lambda_data.append({
                        'function_name': function_name,
                        'function_arn': config_response.get('FunctionArn'),
                        'runtime': config_response.get('Runtime'),
                        'role': config_response.get('Role'),
                        'handler': config_response.get('Handler'),
                        'code_size': config_response.get('CodeSize'),
                        'timeout': config_response.get('Timeout'),
                        'memory_size': config_response.get('MemorySize'),
                        'is_in_vpc': is_in_vpc,
                        'vpc_id': vpc_config.get('VpcId'),
                        'subnet_ids': json.dumps(vpc_config.get('SubnetIds', [])),
                        'security_group_ids': json.dumps(vpc_config.get('SecurityGroupIds', [])),
                        'has_resource_policy': has_resource_policy,
                        'policy_document': policy_document,
                        'environment_variables': json.dumps(list(config_response.get('Environment', {}).get('Variables', {}).keys())),  # Only keys for security
                        'kms_key_arn': config_response.get('KMSKeyArn'),
                        'last_modified': config_response.get('LastModified'),
                        'collected_at': datetime.utcnow().isoformat()
                    })
                    
                except Exception as func_error:
                    logger.warning(f"Failed to get config for function {function_name}: {func_error}")
                    continue
            
            logger.info(f"Collected {len(lambda_data)} Lambda functions")
            return lambda_data
            
        except Exception as e:
            logger.error(f"Failed to collect Lambda data: {e}")
            return []