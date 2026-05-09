# AWS Security Observatory

A comprehensive security monitoring and alerting system for AWS environments with AI-powered threat detection and enterprise-grade CI/CD pipeline.

## 🚀 Features

- **Real-time Security Monitoring**: Continuous monitoring of 12+ AWS security services
- **AI-Powered Threat Detection**: Advanced pattern recognition and anomaly detection
- **Interactive Dashboard**: Web-based dashboard with CloudTrail viewer and security visualization
- **Automated Alerting**: Real-time security alerts with risk scoring and correlation
- **Enterprise CI/CD**: Full CodePipeline integration with automated deployments
- **Zero-Downtime Deployments**: Blue/green deployments with automatic rollback
- **Security Compliance**: Read-only permissions, no stored credentials, VPC isolation

## 🏗️ Deployment Options

### Option 1: Simple EC2 Deployment
```bash
aws cloudformation create-stack \
  --stack-name security-observatory \
  --template-body file://cloudformation/aws-security-observatory-ec2.yaml \
  --parameters ParameterKey=KeyPairName,ParameterValue=YOUR_KEY \
  --capabilities CAPABILITY_IAM
```

### Option 2: Full CI/CD Pipeline (Recommended)
```bash
aws cloudformation create-stack \
  --stack-name security-observatory-cicd \
  --template-body file://cloudformation/aws-security-observatory-cicd.yaml \
  --parameters \
    ParameterKey=RepositoryName,ParameterValue=aws-security-observatory \
    ParameterKey=BranchName,ParameterValue=main \
  --capabilities CAPABILITY_IAM CAPABILITY_NAMED_IAM
```

## 🔄 CI/CD Pipeline Features

### Automated Pipeline Stages
1. **Source**: CodeCommit integration with CloudWatch Events triggers
2. **Build**: Code quality checks, security scanning, testing
3. **Deploy**: Zero-downtime deployment with CodeDeploy
4. **Validate**: Health checks and rollback on failure

### Security & Quality Gates
- ✅ **Code Quality**: Automated linting with flake8
- ✅ **Security Scanning**: Bandit security analysis
- ✅ **Testing**: Automated test execution
- ✅ **Dependency Scanning**: Vulnerability checks
- ✅ **Infrastructure Security**: VPC isolation, encrypted artifacts

### High Availability
- ✅ **Auto Scaling**: 1-2 instances with health checks
- ✅ **Rolling Deployments**: Zero-downtime updates
- ✅ **Auto Rollback**: Automatic failure recovery
- ✅ **Multi-AZ**: Cross-availability zone deployment

## 📊 Monitored AWS Services

| Service | Capability | Risk Detection |
|---------|------------|----------------|
| **CloudTrail** | API activity monitoring | Suspicious user behavior, privilege escalation |
| **GuardDuty** | Threat detection findings | Malware, compromised instances, data exfiltration |
| **Security Hub** | Centralized security findings | Compliance violations, security standards |
| **Inspector** | Vulnerability assessments | Software vulnerabilities, network reachability |
| **Config** | Compliance monitoring | Configuration drift, policy violations |
| **IAM** | Identity and access | Overprivileged users, unused credentials |
| **S3** | Bucket security | Public buckets, policy misconfigurations |
| **VPC** | Network security | Flow logs analysis, security group violations |
| **Lambda** | Function security | Overprivileged functions, public access |
| **RDS** | Database security | Public databases, encryption status |
| **Access Analyzer** | Resource access | External access, unintended permissions |

## 📈 Dashboard Features

### Main Dashboard
- Real-time security metrics and alerts
- Service health monitoring
- Threat detection summaries
- Risk scoring and trending

### CloudTrail Viewer
- Interactive event filtering (user, event, IP, time)
- Expandable event details with JSON formatting
- Activity timeline charts
- Top users, events, and source IPs
- Mobile-responsive design

### Security Alerts
- AI-powered threat correlation
- Risk-based alert prioritization
- Alert resolution tracking
- Historical trend analysis

## 🔒 Security Architecture

```
┌─────────────────┐    ┌──────────────────┐    ┌─────────────────┐
│  CodeCommit     │───▶│   CodePipeline   │───▶│   CodeBuild     │
│   Repository    │    └──────────────────┘    └─────────────────┘
└─────────────────┘                                     │
        │                       │                        ▼
        ▼                       ▼                ┌─────────────────┐
┌─────────────────┐    ┌──────────────────┐    │  Build Artifacts│
│ CloudWatch      │    │   CodeDeploy     │◀───└─────────────────┘
│ Events Rule     │───▶└──────────────────┘
└─────────────────┘             │
                                ▼
┌─────────────────┐    ┌──────────────────┐    ┌─────────────────┐
│   Auto Scaling  │◀───│  EC2 Instances   │───▶│   Dashboard     │
│      Group      │    │  (IAM Roles)     │    │   (Port 5000)   │
└─────────────────┘    └──────────────────┘    └─────────────────┘
```

## 💰 Cost Breakdown

### CI/CD Pipeline (Monthly)
| Service | Cost |
|---------|------|
| CodePipeline | $1 |
| CodeBuild | ~$5 |
| S3 Artifacts | ~$1 |
| **Pipeline Total** | **~$7** |

### Infrastructure (Monthly)
| Resource | Cost |
|----------|------|
| EC2 t3.medium | ~$30 |
| EBS Storage | ~$2 |
| Data Transfer | ~$3 |
| **Infrastructure Total** | **~$35** |

**Total Monthly Cost: ~$42**

## 🚀 Quick Start

### 1. Repository Setup
```bash
# Deploy the CI/CD pipeline first (creates CodeCommit repository)
aws cloudformation create-stack \
  --stack-name security-observatory-cicd \
  --template-body file://cloudformation/aws-security-observatory-cicd.yaml \
  --capabilities CAPABILITY_IAM CAPABILITY_NAMED_IAM

# Get the repository clone URL
aws cloudformation describe-stacks \
  --stack-name security-observatory-cicd \
  --query 'Stacks[0].Outputs[?OutputKey==`CodeCommitRepositoryURL`].OutputValue' \
  --output text

# Clone and push your code
git clone CODECOMMIT_CLONE_URL
cd aws-security-observatory
# Copy your application files here
git add .
git commit -m "Initial deployment"
git push origin main
```

### 2. Deploy CI/CD Pipeline
See [CICD_DEPLOYMENT_INSTRUCTIONS.md](CICD_DEPLOYMENT_INSTRUCTIONS.md) for detailed setup.

### 3. Push Changes
```bash
git add .
git commit -m "Deploy security observatory"
git push origin main
```

### 4. Monitor Deployment
- **Pipeline**: AWS CodePipeline Console
- **Builds**: AWS CodeBuild Console  
- **Deployments**: AWS CodeDeploy Console
- **Repository**: AWS CodeCommit Console
- **Application**: http://INSTANCE_IP:5000

## 🔧 Configuration

### Environment Variables
```bash
# AWS Configuration (uses AWS CLI by default)
AWS_REGION=us-east-1

# OpenAI for AI analysis (optional)
OPENAI_API_KEY=your_openai_key

# Database
DATABASE_URL=sqlite:///security_data.db  # Local
DATABASE_URL=postgresql://...            # Production

# Dashboard
FLASK_ENV=development
FLASK_PORT=5000
```

### AWS Permissions Required
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "cloudtrail:LookupEvents",
        "guardduty:ListDetectors",
        "guardduty:ListFindings",
        "guardduty:GetFindings",
        "ec2:DescribeSecurityGroups",
        "iam:ListUsers",
        "iam:ListAttachedUserPolicies",
        "s3:ListAllMyBuckets",
        "s3:GetBucketPolicy",
        "logs:DescribeLogGroups",
        "logs:FilterLogEvents"
      ],
      "Resource": "*"
    }
  ]
}
```

## 📚 Documentation

- [CI/CD Deployment Guide](CICD_DEPLOYMENT_INSTRUCTIONS.md)
- [Simple EC2 Deployment](DEPLOYMENT_INSTRUCTIONS.md)
- [Architecture Overview](docs/architecture.md)
- [Security Features](docs/security.md)
- [API Documentation](docs/api.md)

## 🛠️ Development

### Local Development
```bash
# Install dependencies
pip install -r requirements.txt

# Run tests
pytest tests/

# Start application
python src/main.py
```

### Code Quality
```bash
# Linting
flake8 src/ --max-line-length=120

# Security scanning
bandit -r src/

# Code formatting
black src/
```

## 🚨 Troubleshooting

### Pipeline Issues
```bash
# Check pipeline status
aws codepipeline get-pipeline-state --name PIPELINE_NAME

# View build logs
aws logs get-log-events --log-group-name /aws/codebuild/PROJECT_NAME
```

### Application Issues
```bash
# SSH to instance
ssh -i YOUR_KEY.pem ec2-user@INSTANCE_IP

# Check service status
sudo systemctl status security-observatory

# View logs
sudo journalctl -u security-observatory -f
```

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Make your changes
4. Add tests for new functionality
5. Commit your changes (`git commit -m 'Add amazing feature'`)
6. Push to the branch (`git push origin feature/amazing-feature`)
7. Open a Pull Request

## 🎯 Enterprise Features

- ✅ **Zero-Downtime Deployments**: Rolling updates with health checks
- ✅ **Auto Scaling**: Automatic capacity management
- ✅ **Security Compliance**: SOC 2, GDPR, HIPAA ready architecture
- ✅ **Monitoring & Alerting**: CloudWatch integration
- ✅ **Disaster Recovery**: Multi-AZ deployment with backup
- ✅ **Cost Optimization**: Right-sized instances with auto-scaling

---

**Ready for Enterprise Deployment** 🚀

This Security Observatory provides enterprise-grade security monitoring with full CI/CD automation, making it perfect for production AWS environments.

---

> Part of my security engineering portfolio at [haggath.re](https://haggath.re)
