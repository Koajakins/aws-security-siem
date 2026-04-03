# AWS Security Observatory - CI/CD Deployment Guide

## 🚀 Complete CI/CD Pipeline with CodePipeline

This setup provides a full CI/CD pipeline using AWS CodeCommit, CodeBuild, and CodeDeploy that automatically deploys your Security Observatory whenever you push code.

## 📋 Prerequisites

### 1. AWS CLI Configuration
```bash
# Ensure AWS CLI is configured with appropriate permissions
aws sts get-caller-identity
```

### 2. EC2 Key Pair (Optional)
Create an EC2 key pair if you want SSH access to the instances.

## 🏗️ Deploy the CI/CD Pipeline

### Deploy with AWS CLI
```bash
aws cloudformation create-stack \
  --stack-name security-observatory-cicd \
  --template-body file://cloudformation/aws-security-observatory-cicd.yaml \
  --parameters \
    ParameterKey=RepositoryName,ParameterValue=aws-security-observatory \
    ParameterKey=BranchName,ParameterValue=main \
    ParameterKey=KeyPairName,ParameterValue=YOUR_KEY_PAIR \
    ParameterKey=AllowedCIDR,ParameterValue=YOUR_IP/32 \
  --capabilities CAPABILITY_IAM CAPABILITY_NAMED_IAM \
  --region us-east-1
```

### Deploy with AWS Console
1. Go to CloudFormation in AWS Console
2. Create Stack → Upload template file
3. Upload `cloudformation/aws-security-observatory-cicd.yaml`
4. Fill in parameters:
   - **RepositoryName**: CodeCommit repository name (e.g., `aws-security-observatory`)
   - **BranchName**: Branch to deploy from (e.g., `main`)
   - **KeyPairName**: EC2 key pair for SSH access
   - **AllowedCIDR**: Your IP address for dashboard access
   - **OpenAIApiKey**: (Optional) For AI-powered analysis

## 📦 Upload Your Code to CodeCommit

### 1. Get Repository Details
```bash
# Get the repository clone URL
aws cloudformation describe-stacks \
  --stack-name security-observatory-cicd \
  --query 'Stacks[0].Outputs[?OutputKey==`CodeCommitRepositoryURL`].OutputValue' \
  --output text
```

### 2. Clone and Push Your Code
```bash
# Clone the empty repository
git clone https://git-codecommit.us-east-1.amazonaws.com/v1/repos/aws-security-observatory

# Copy your application files
cp -r /path/to/your/security-observatory/* aws-security-observatory/

# Commit and push
cd aws-security-observatory
git add .
git commit -m "Initial Security Observatory deployment"
git push origin main
```

### 3. Alternative: Push Existing Repository
```bash
# If you already have a git repository
cd your-existing-repository
git remote add codecommit https://git-codecommit.us-east-1.amazonaws.com/v1/repos/aws-security-observatory
git push codecommit main
```

## 🔄 How the CI/CD Pipeline Works

### Pipeline Stages

1. **Source Stage**
   - Monitors your CodeCommit repository
   - Triggers on push to main branch via CloudWatch Events
   - Downloads source code

2. **Build Stage**
   - Runs code quality checks (flake8)
   - Performs security scanning (bandit)
   - Runs tests (if present)
   - Installs dependencies
   - Creates deployment package

3. **Deploy Stage**
   - Uses CodeDeploy for zero-downtime deployment
   - Stops old application
   - Installs new version
   - Starts application
   - Validates deployment

### Auto Scaling & High Availability
- **Auto Scaling Group**: Maintains 1-2 instances
- **Health Checks**: Automatic replacement of unhealthy instances
- **Rolling Deployments**: Zero-downtime updates
- **Auto Rollback**: Automatic rollback on deployment failures

## 📊 Monitoring Your Pipeline

### Pipeline Status
```bash
# Check pipeline status
aws codepipeline get-pipeline-state --name security-observatory-cicd-pipeline

# View pipeline executions
aws codepipeline list-pipeline-executions --pipeline-name security-observatory-cicd-pipeline
```

### Build Logs
```bash
# List build projects
aws codebuild list-projects

# Get build logs
aws codebuild batch-get-builds --ids BUILD_ID
```

### Deployment Status
```bash
# Check deployment status
aws deploy list-deployments --application-name security-observatory-cicd-app

# Get deployment details
aws deploy get-deployment --deployment-id DEPLOYMENT_ID
```

## 🔧 Pipeline URLs (After Deployment)

Access these from CloudFormation outputs:

- **CodePipeline Console**: Monitor pipeline executions
- **CodeBuild Console**: View build logs and reports
- **CodeDeploy Console**: Track deployments
- **CodeCommit Console**: Manage source code
- **CloudWatch Logs**: Application and build logs

## 🚀 Making Changes

### Automatic Deployment
1. Make changes to your code
2. Commit and push to CodeCommit:
   ```bash
   git add .
   git commit -m "Update security monitoring"
   git push origin main
   ```
3. Pipeline automatically triggers via CloudWatch Events
4. Monitor progress in CodePipeline console
5. New version deploys automatically

### Manual Pipeline Trigger
```bash
aws codepipeline start-pipeline-execution --name security-observatory-cicd-pipeline
```

## 🔒 Security Features

### Build Security
- ✅ **Code Quality Checks**: Automated linting with flake8
- ✅ **Security Scanning**: Bandit security analysis
- ✅ **Dependency Scanning**: Checks for vulnerable packages
- ✅ **VPC Isolation**: Build runs in private subnet

### Deployment Security
- ✅ **IAM Roles**: Least privilege access
- ✅ **Encrypted Artifacts**: S3 bucket encryption
- ✅ **Network Isolation**: VPC with security groups
- ✅ **Auto Rollback**: Automatic failure recovery

### Runtime Security
- ✅ **Read-Only Permissions**: Cannot modify AWS resources
- ✅ **Instance Profiles**: No stored credentials
- ✅ **CloudWatch Monitoring**: Full observability
- ✅ **Auto Scaling**: High availability

## 📈 Cost Optimization

### Pipeline Costs (Monthly Estimates)
| Service | Cost |
|---------|------|
| CodePipeline | $1/pipeline |
| CodeBuild | ~$5 (100 builds) |
| CodeDeploy | Free |
| S3 Artifacts | ~$1 |
| **Total Pipeline** | **~$7/month** |

### Infrastructure Costs
| Resource | Cost |
|----------|------|
| EC2 t3.medium | ~$30 |
| EBS Storage | ~$2 |
| Data Transfer | ~$3 |
| **Total Infrastructure** | **~$35/month** |

**Total Monthly Cost: ~$42**

## 🛠️ Advanced Configuration

### Custom Build Commands
Edit `buildspec.yml` to customize:
- Add more tests
- Include additional security scans
- Custom deployment steps
- Environment-specific configurations

### Multi-Environment Deployment
Create separate stacks for different environments:
```bash
# Development environment
aws cloudformation create-stack \
  --stack-name security-observatory-dev \
  --template-body file://cloudformation/aws-security-observatory-cicd.yaml \
  --parameters ParameterKey=GitHubBranch,ParameterValue=develop

# Production environment  
aws cloudformation create-stack \
  --stack-name security-observatory-prod \
  --template-body file://cloudformation/aws-security-observatory-cicd.yaml \
  --parameters ParameterKey=GitHubBranch,ParameterValue=main
```

### Blue/Green Deployments
Update deployment configuration for blue/green:
```bash
aws deploy update-deployment-group \
  --application-name security-observatory-cicd-app \
  --current-deployment-group-name security-observatory-cicd-deployment-group \
  --blue-green-deployment-configuration terminateBlueInstancesOnDeploymentSuccess=true,deploymentReadyOption=CONTINUE_DEPLOYMENT
```

## 🚨 Troubleshooting

### Pipeline Failures

#### Source Stage Issues
- Verify GitHub token permissions
- Check repository name and branch
- Ensure webhook is configured

#### Build Stage Issues
```bash
# View build logs
aws logs get-log-events \
  --log-group-name /aws/codebuild/security-observatory-cicd-build \
  --log-stream-name STREAM_NAME
```

#### Deploy Stage Issues
```bash
# Check CodeDeploy agent status
sudo service codedeploy-agent status

# View deployment logs
sudo tail -f /var/log/aws/codedeploy-agent/codedeploy-agent.log
```

### Application Issues
```bash
# SSH to instance
ssh -i YOUR_KEY.pem ec2-user@INSTANCE_IP

# Check application status
sudo systemctl status security-observatory

# View application logs
sudo journalctl -u security-observatory -f

# Check application health
curl http://localhost:5000/api/stats
```

### Rollback Deployment
```bash
# Stop current deployment
aws deploy stop-deployment --deployment-id DEPLOYMENT_ID --auto-rollback-enabled

# Manual rollback to previous version
aws deploy create-deployment \
  --application-name security-observatory-cicd-app \
  --deployment-group-name security-observatory-cicd-deployment-group \
  --revision revisionType=S3,s3Location=bucket=BUCKET,key=PREVIOUS_VERSION.zip
```

## 🧹 Cleanup

### Delete Pipeline Only
```bash
aws cloudformation delete-stack --stack-name security-observatory-cicd
```

### Complete Cleanup
```bash
# Delete all resources
aws cloudformation delete-stack --stack-name security-observatory-cicd

# Verify deletion
aws cloudformation describe-stacks --stack-name security-observatory-cicd
```

## 📞 Support & Monitoring

### Health Checks
- **Pipeline Health**: Monitor in CodePipeline console
- **Application Health**: `http://INSTANCE_IP:5000/api/stats`
- **Infrastructure Health**: CloudWatch dashboards

### Notifications
Set up SNS notifications for pipeline events:
```bash
aws sns create-topic --name security-observatory-notifications
aws codepipeline put-webhook --webhook file://webhook-config.json
```

### Monitoring Dashboards
- **CodePipeline**: Pipeline execution history
- **CodeBuild**: Build metrics and logs  
- **CodeDeploy**: Deployment success rates
- **CloudWatch**: Application and infrastructure metrics

---

## 🎯 Next Steps

1. **Deploy the pipeline** using the instructions above
2. **Push a test change** to trigger your first deployment
3. **Monitor the pipeline** execution in the AWS console
4. **Set up notifications** for deployment events
5. **Configure additional environments** as needed

Your Security Observatory now has enterprise-grade CI/CD with automatic deployments, security scanning, and zero-downtime updates! 🚀