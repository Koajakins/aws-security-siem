#!/usr/bin/env python3
"""
Upload Security Observatory code to CodeCommit repository
"""

import os
import subprocess
import sys
import boto3
from botocore.exceptions import ClientError

def run_command(command, cwd=None):
    """Run a shell command and return the result"""
    try:
        result = subprocess.run(
            command, 
            shell=True, 
            cwd=cwd,
            capture_output=True, 
            text=True, 
            check=True
        )
        return result.stdout.strip()
    except subprocess.CalledProcessError as e:
        print(f"❌ Command failed: {command}")
        print(f"Error: {e.stderr}")
        return None

def get_repository_url(stack_name):
    """Get CodeCommit repository URL from CloudFormation stack"""
    try:
        cf = boto3.client('cloudformation')
        response = cf.describe_stacks(StackName=stack_name)
        
        for output in response['Stacks'][0]['Outputs']:
            if output['OutputKey'] == 'CodeCommitRepositoryURL':
                return output['OutputValue']
        
        print(f"❌ Could not find CodeCommit repository URL in stack {stack_name}")
        return None
        
    except ClientError as e:
        print(f"❌ Error accessing CloudFormation stack: {e}")
        return None

def main():
    print("🚀 AWS Security Observatory - CodeCommit Upload")
    print("=" * 50)
    
    # Get stack name
    stack_name = input("Enter CloudFormation stack name [security-observatory-cicd]: ").strip()
    if not stack_name:
        stack_name = "security-observatory-cicd"
    
    print(f"\n📋 Getting repository details from stack: {stack_name}")
    
    # Get repository URL
    repo_url = get_repository_url(stack_name)
    if not repo_url:
        sys.exit(1)
    
    print(f"✅ Repository URL: {repo_url}")
    
    # Check if git is available
    if not run_command("git --version"):
        print("❌ Git is not installed or not in PATH")
        sys.exit(1)
    
    # Create temporary directory for cloning
    temp_dir = "temp_codecommit_repo"
    
    print(f"\n📦 Cloning repository to {temp_dir}")
    
    # Remove existing temp directory if it exists
    if os.path.exists(temp_dir):
        if os.name == 'nt':  # Windows
            run_command(f"rmdir /s /q {temp_dir}")
        else:  # Unix/Linux/Mac
            run_command(f"rm -rf {temp_dir}")
    
    # Clone the repository
    if not run_command(f"git clone {repo_url} {temp_dir}"):
        print("❌ Failed to clone repository")
        sys.exit(1)
    
    print("✅ Repository cloned successfully")
    
    # Copy application files
    print("\n📁 Copying application files...")
    
    files_to_copy = [
        "src/",
        "cloudformation/",
        "scripts/",
        "tests/",
        "requirements.txt",
        ".env.example",
        "appspec.yml",
        "buildspec.yml",
        "README.md",
        "DEPLOYMENT_INSTRUCTIONS.md",
        "CICD_DEPLOYMENT_INSTRUCTIONS.md"
    ]
    
    for file_path in files_to_copy:
        if os.path.exists(file_path):
            if os.path.isdir(file_path):
                # Copy directory
                if os.name == 'nt':  # Windows
                    run_command(f"xcopy /E /I /Y {file_path} {temp_dir}\\{file_path}")
                else:  # Unix/Linux/Mac
                    run_command(f"cp -r {file_path} {temp_dir}/")
            else:
                # Copy file
                if os.name == 'nt':  # Windows
                    run_command(f"copy {file_path} {temp_dir}\\")
                else:  # Unix/Linux/Mac
                    run_command(f"cp {file_path} {temp_dir}/")
            print(f"✅ Copied {file_path}")
        else:
            print(f"⚠️  Skipped {file_path} (not found)")
    
    # Commit and push
    print("\n📤 Committing and pushing to CodeCommit...")
    
    # Configure git user if not set
    run_command("git config user.name 'Security Observatory'", cwd=temp_dir)
    run_command("git config user.email 'security-observatory@example.com'", cwd=temp_dir)
    
    # Add all files
    if not run_command("git add .", cwd=temp_dir):
        print("❌ Failed to add files to git")
        sys.exit(1)
    
    # Check if there are changes to commit
    status = run_command("git status --porcelain", cwd=temp_dir)
    if not status:
        print("ℹ️  No changes to commit")
    else:
        # Commit changes
        if not run_command('git commit -m "Deploy AWS Security Observatory"', cwd=temp_dir):
            print("❌ Failed to commit changes")
            sys.exit(1)
        
        # Push to main branch
        if not run_command("git push origin main", cwd=temp_dir):
            print("❌ Failed to push to CodeCommit")
            print("💡 Make sure you have AWS CLI configured with CodeCommit permissions")
            sys.exit(1)
        
        print("✅ Code pushed successfully!")
    
    # Cleanup
    print(f"\n🧹 Cleaning up {temp_dir}")
    if os.name == 'nt':  # Windows
        run_command(f"rmdir /s /q {temp_dir}")
    else:  # Unix/Linux/Mac
        run_command(f"rm -rf {temp_dir}")
    
    print("\n🎉 Upload completed successfully!")
    print("\n📊 Next steps:")
    print("1. Monitor the pipeline in AWS CodePipeline console")
    print("2. Check build progress in AWS CodeBuild console")
    print("3. View deployment status in AWS CodeDeploy console")
    print("4. Access your dashboard once deployment completes")
    
    # Get pipeline URL
    try:
        cf = boto3.client('cloudformation')
        response = cf.describe_stacks(StackName=stack_name)
        
        for output in response['Stacks'][0]['Outputs']:
            if output['OutputKey'] == 'PipelineURL':
                print(f"\n🔗 Pipeline URL: {output['OutputValue']}")
                break
    except:
        pass

if __name__ == "__main__":
    main()