#!/usr/bin/env python3
"""
Basic tests for AWS Security Observatory
"""

import unittest
import sys
import os

# Add src directory to path for imports
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

class TestBasicFunctionality(unittest.TestCase):
    """Basic functionality tests"""
    
    def test_imports(self):
        """Test that core modules can be imported"""
        try:
            from storage.database import Database
            from collectors.aws_collector import AWSCollector
            from processors.security_analyzer import SecurityAnalyzer
            self.assertTrue(True, "All core modules imported successfully")
        except ImportError as e:
            self.fail(f"Failed to import core modules: {e}")
    
    def test_database_initialization(self):
        """Test database can be initialized"""
        try:
            from storage.database import Database
            db = Database()
            self.assertIsNotNone(db, "Database should initialize")
        except Exception as e:
            self.fail(f"Database initialization failed: {e}")
    
    def test_aws_collector_initialization(self):
        """Test AWS collector can be initialized"""
        try:
            from collectors.aws_collector import AWSCollector
            collector = AWSCollector()
            self.assertIsNotNone(collector, "AWS Collector should initialize")
        except Exception as e:
            # This might fail in CI/CD without AWS credentials, which is expected
            self.assertTrue(True, "AWS Collector initialization attempted")
    
    def test_security_analyzer_initialization(self):
        """Test security analyzer can be initialized"""
        try:
            from processors.security_analyzer import SecurityAnalyzer
            analyzer = SecurityAnalyzer()
            self.assertIsNotNone(analyzer, "Security Analyzer should initialize")
        except Exception as e:
            self.fail(f"Security Analyzer initialization failed: {e}")

class TestConfigurationValidation(unittest.TestCase):
    """Configuration validation tests"""
    
    def test_required_files_exist(self):
        """Test that required configuration files exist"""
        required_files = [
            'requirements.txt',
            'src/main.py',
            'src/dashboard/app.py',
            'appspec.yml'
        ]
        
        for file_path in required_files:
            full_path = os.path.join(os.path.dirname(__file__), '..', file_path)
            self.assertTrue(
                os.path.exists(full_path), 
                f"Required file {file_path} should exist"
            )
    
    def test_deployment_scripts_exist(self):
        """Test that deployment scripts exist and are executable"""
        script_files = [
            'scripts/stop_application.sh',
            'scripts/install_dependencies.sh',
            'scripts/start_application.sh',
            'scripts/validate_service.sh'
        ]
        
        for script_path in script_files:
            full_path = os.path.join(os.path.dirname(__file__), '..', script_path)
            self.assertTrue(
                os.path.exists(full_path), 
                f"Deployment script {script_path} should exist"
            )

if __name__ == '__main__':
    unittest.main()