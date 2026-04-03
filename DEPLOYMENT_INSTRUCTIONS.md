# AWS Security Observatory - EC2 Deployment

## 🚀 Quick Deployment

### Prerequisites
- AWS CLI configured with CloudFormation permissions
- EC2 Key Pair (optional, for SSH access)

### 1. Deploy the Stack
```bash
aws cloudformation create-stack \
  --stack-name security-observatory \
  --template-body file://cloudformation/aws-security-observatory-ec2.yaml \
  --parameters \
    ParameterKey=KeyPairName,ParameterValue=YOUR_KEY_PAIR_NAME \
    ParameterKey=AllowedCIDR,ParameterValue=YOUR_IP_ADDRESS/32 \
  --capabilities CAPABILITY_IAM \
  --region us-east-1
```

### 2. Monitor Deployment (5-10 minutes)
```bash
aws cloudformation describe-stacks \
  --stack-name security-observatory \
  --query 'Stacks[0].StackStatus'
```

### 3. Get Dashboard URL
```bash
aws cloudformation describe-stacks \
  --stack-name security-observatory \
  --query 'Stacks[0].Outputs[?OutputKey==`DashboardURL`].OutputValue' \
  --output text
```

## 🔒 Security Features

### IAM Role Permissions (Read-Only)
The EC2 instance uses an IAM instance profile with these permissions:
- ✅ **CloudTrail**: Read API activity logs
- ✅ **GuardDuty**: Read threat detection findings  
- ✅ **Security Hub**: Read security findings
- ✅ **Inspector**: Read vulnerability assessments
- ✅ **Config**: Read compliance status
- ✅ **IAM**: List users and policies (read-only)
- ✅ **S3**: List buckets and read policies
- ✅ **EC2**: Describe security groups and instances
- ✅ **Lambda**: List functions and configurations
- ✅ **RDS**: Describe database instances

### Network Security
- ✅ **VPC Isolation**: Dedicated VPC with controlled access
- ✅ **Security Groups**: Restricted to your IP range only
- ✅ **No Public Database**: SQLite runs locally on instance
- ✅ **HTTPS Ready**: Can add SSL certificate later

### Instance Security
- ✅ **No Stored Credentials**: Uses IAM instance profile automatically
- ✅ **Automatic Updates**: Amazon Linux 2023 with security patches
- ✅ **CloudWatch Logging**: Application logs monitored
- ✅ **Systemd Service**: Automatic restart on failure

## 📊 What You Get

### Dashboard Features
- **Main Dashboard**: http://INSTANCE_IP:5000
- **CloudTrail Viewer**: http://INSTANCE_IP:5000/cloudtrail
- **Real-time Security Alerts**: AI-powered threat detection
- **Interactive Filtering**: Search by user, event, IP, time
- **Security Metrics**: Charts and statistics
- **Mobile Responsive**: Works on all devices

### Monitored Services
- CloudTrail API activity (50+ events)
- IAM users and policies (security alerts)
- S3 bucket configurations
- Lambda function security
- Security group misconfigurations
- Network traffic analysis (if VPC Flow Logs enabled)

## 💰 Cost Estimate

| Resource | Monthly Cost |
|----------|-------------|
| t3.medium EC2 | ~$30 |
| EBS Storage (20GB) | ~$2 |
| Data Transfer | ~$3 |
| **Total** | **~$35/month** |

## 🛠️ Management

### SSH Access (if key pair provided)
```bash
ssh -i YOUR_KEY.pem ec2-user@INSTANCE_IP
```

### View Application Logs
```bash
sudo journalctl -u security-observatory -f
```

### Restart Service
```bash
sudo systemctl restart security-observatory
```

### Update Application
```bash
cd /opt/security-observatory
sudo systemctl stop security-observatory
# Update files
sudo systemctl start security-observatory
```

## 🔧 Customization

### Add OpenAI Integration
1. Get OpenAI API key
2. Update stack with parameter:
```bash
aws cloudformation update-stack \
  --stack-name security-observatory \
  --use-previous-template \
  --parameters ParameterKey=OpenAIApiKey,ParameterValue=YOUR_API_KEY \
  --capabilities CAPABILITY_IAM
```

### Enable Additional AWS Services
The application automatically detects and monitors:
- GuardDuty (if enabled)
- Security Hub (if subscribed)
- Inspector (if enabled)
- Config (if configured)
- VPC Flow Logs (if enabled)

### Restrict Access Further
Update the AllowedCIDR parameter to your specific IP:
```bash
aws cloudformation update-stack \
  --stack-name security-observatory \
  --use-previous-template \
  --parameters ParameterKey=AllowedCIDR,ParameterValue=YOUR_SPECIFIC_IP/32
```

## 🚨 Troubleshooting

### Dashboard Not Loading
1. Check security group allows your IP
2. Verify instance is running
3. Check application logs: `sudo journalctl -u security-observatory`

### No AWS Data
1. Verify IAM role permissions
2. Check if AWS services are enabled in your account
3. Review application logs for AWS API errors

### Performance Issues
1. Upgrade to larger instance type
2. Enable CloudWatch detailed monitoring
3. Check database size and optimize queries

## 🧹 Cleanup

### Delete Everything
```bash
aws cloudformation delete-stack --stack-name security-observatory
```

### Verify Deletion
```bash
aws cloudformation describe-stacks --stack-name security-observatory
```

## 📞 Support

### CloudFormation Events
```bash
aws cloudformation describe-stack-events --stack-name security-observatory
```

### Instance Status
```bash
aws ec2 describe-instances --filters "Name=tag:Name,Values=SecurityObservatory-Instance"
```

### Application Health
Visit: http://INSTANCE_IP:5000/api/stats

---

## 🎯 Security Team Approved Features

- ✅ **No Local Credentials**: All access via IAM roles
- ✅ **Read-Only Permissions**: Cannot modify AWS resources
- ✅ **Network Isolation**: VPC with restricted access
- ✅ **Audit Trail**: All actions logged to CloudWatch
- ✅ **Principle of Least Privilege**: Minimal required permissions
- ✅ **Infrastructure as Code**: Reproducible deployment
- ✅ **No Data Exfiltration**: Data stays in your AWS account