#!/usr/bin/env python3
"""
AWS Deployment Script
Deploy the Security Observatory to AWS using CloudFormation
"""

import boto3
import json
import time
import sys
from botocore.exceptions import ClientError

def get_vpc_and_subnets():
    """Get default VPC and subnets for deployment"""
    ec2 = boto3.client('ec2')
    
    # Get default VPC
    vpcs = ec2.describe_vpcs(Filters=[{'Name': 'is-default', 'Values': ['true']}])
    if not vpcs['Vpcs']:
        print("❌ No default VPC found. Please specify VPC ID manually.")
        return None, None
    
    vpc_id = vpcs['Vpcs'][0]['VpcId']
    print(f"✅ Found default VPC: {vpc_id}")
    
    # Get subnets in the VPC
    subnets = ec2.describe_subnets(Filters=[{'Name': 'vpc-id', 'Values': [vpc_id]}])
    subnet_ids = [subnet['SubnetId'] for subnet in subnets['Subnets']]
    
    if len(subnet_ids) < 2:
        print("❌ Need at least 2 subnets for deployment")
        return None, None
    
    print(f"✅ Found {len(subnet_ids)} subnets: {', '.join(subnet_ids[:2])}")
    return vpc_id, subnet_ids[:2]

def deploy_stack(stack_name, vpc_id, subnet_ids, openai_key=""):
    """Deploy the CloudFormation stack"""
    cf = boto3.client('cloudformation')
    
    # Read the CloudFormation template
    try:
        with open('cloudformation/security-observatory.yaml', 'r') as f:
            template_body = f.read()
    except FileNotFoundError:
        print("❌ CloudFormation template not found at cloudformation/security-observatory.yaml")
        return False
    
    parameters = [
        {'ParameterKey': 'VpcId', 'ParameterValue': vpc_id},
        {'ParameterKey': 'SubnetIds', 'ParameterValue': ','.join(subnet_ids)},
        {'ParameterKey': 'OpenAIApiKey', 'ParameterValue': openai_key}
    ]
    
    try:
        print(f"🚀 Deploying stack: {stack_name}")
        response = cf.create_stack(
            StackName=stack_name,
            TemplateBody=template_body,
            Parameters=parameters,
            Capabilities=['CAPABILITY_IAM'],
            Tags=[
                {'Key': 'Project', 'Value': 'SecurityObservatory'},
                {'Key': 'Environment', 'Value': 'Production'}
            ]
        )
        
        stack_id = response['StackId']
        print(f"✅ Stack creation initiated: {stack_id}")
        
        # Wait for stack creation to complete
        print("⏳ Waiting for stack creation to complete...")
        waiter = cf.get_waiter('stack_create_complete')
        waiter.wait(
            StackName=stack_name,
            WaiterConfig={'Delay': 30, 'MaxAttempts': 60}
        )
        
        # Get stack outputs
        stack_info = cf.describe_stacks(StackName=stack_name)
        outputs = stack_info['Stacks'][0].get('Outputs', [])
        
        print("\n🎉 Deployment completed successfully!")
        print("📊 Stack Outputs:")
        for output in outputs:
            print(f"  {output['OutputKey']}: {output['OutputValue']}")
        
        return True
        
    except ClientError as e:
        error_code = e.response['Error']['Code']
        if error_code == 'AlreadyExistsException':
            print(f"❌ Stack {stack_name} already exists")
        else:
            print(f"❌ Deployment failed: {e}")
        return False
    except Exception as e:
        print(f"❌ Unexpected error: {e}")
        return False

def update_stack(stack_name, vpc_id, subnet_ids, openai_key=""):
    """Update an existing CloudFormation stack"""
    cf = boto3.client('cloudformation')
    
    try:
        with open('cloudformation/security-observatory.yaml', 'r') as f:
            template_body = f.read()
    except FileNotFoundError:
        print("❌ CloudFormation template not found")
        return False
    
    parameters = [
        {'ParameterKey': 'VpcId', 'ParameterValue': vpc_id},
        {'ParameterKey': 'SubnetIds', 'ParameterValue': ','.join(subnet_ids)},
        {'ParameterKey': 'OpenAIApiKey', 'ParameterValue': openai_key}
    ]
    
    try:
        print(f"🔄 Updating stack: {stack_name}")
        cf.update_stack(
            StackName=stack_name,
            TemplateBody=template_body,
            Parameters=parameters,
            Capabilities=['CAPABILITY_IAM']
        )
        
        print("⏳ Waiting for stack update to complete...")
        waiter = cf.get_waiter('stack_update_complete')
        waiter.wait(StackName=stack_name)
        
        print("✅ Stack update completed successfully!")
        return True
        
    except ClientError as e:
        if 'No updates are to be performed' in str(e):
            print("ℹ️ No updates needed - stack is already up to date")
            return True
        else:
            print(f"❌ Update failed: {e}")
            return False

def main():
    """Main deployment function"""
    print("🛡️ AWS Security Observatory Deployment")
    print("=" * 50)
    
    # Check AWS credentials
    try:
        sts = boto3.client('sts')
        identity = sts.get_caller_identity()
        print(f"✅ AWS Account: {identity['Account']}")
        print(f"✅ User/Role: {identity['Arn']}")
    except Exception as e:
        print(f"❌ AWS credentials not configured: {e}")
        print("💡 Run 'aws configure' first")
        return
    
    # Get VPC and subnets
    vpc_id, subnet_ids = get_vpc_and_subnets()
    if not vpc_id or not subnet_ids:
        return
    
    # Get deployment parameters
    stack_name = input("\n📝 Enter stack name (default: security-observatory): ").strip()
    if not stack_name:
        stack_name = "security-observatory"
    
    openai_key = input("🔑 Enter OpenAI API key (optional, press Enter to skip): ").strip()
    
    # Check if stack exists
    cf = boto3.client('cloudformation')
    try:
        cf.describe_stacks(StackName=stack_name)
        stack_exists = True
        print(f"ℹ️ Stack {stack_name} already exists")
    except ClientError:
        stack_exists = False
    
    # Deploy or update
    if stack_exists:
        choice = input("🔄 Update existing stack? (y/N): ").strip().lower()
        if choice == 'y':
            success = update_stack(stack_name, vpc_id, subnet_ids, openai_key)
        else:
            print("❌ Deployment cancelled")
            return
    else:
        success = deploy_stack(stack_name, vpc_id, subnet_ids, openai_key)
    
    if success:
        print(f"\n🌐 Your Security Observatory is now running on AWS!")
        print(f"📊 Access the dashboard via the LoadBalancerURL output")
        print(f"🔄 Data collection runs automatically every hour")
        print(f"💡 Monitor logs in CloudWatch: /ecs/security-observatory")
    else:
        print("\n❌ Deployment failed. Check the error messages above.")

if __name__ == "__main__":
    main()