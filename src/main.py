#!/usr/bin/env python3
"""
AWS Security Observability Pipeline
Main entry point for the security monitoring system
"""

import os
import time
import logging
from dotenv import load_dotenv
from collectors.aws_collector import AWSCollector
from processors.security_analyzer import SecurityAnalyzer
from storage.database import Database
from dashboard.app import create_app

# Load environment variables
load_dotenv()

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

def main():
    """Main application entry point"""
    logger.info("Starting AWS Security Observability Pipeline")
    
    # Initialize components
    db = Database()
    collector = AWSCollector()
    analyzer = SecurityAnalyzer()
    
    # Create dashboard app
    app = create_app(db)
    
    logger.info("System initialized successfully")
    logger.info("Dashboard available at http://localhost:5000")
    
    # Start the dashboard
    app.run(
        host='0.0.0.0',
        port=int(os.getenv('FLASK_PORT', 5000)),
        debug=os.getenv('FLASK_ENV') == 'development'
    )

if __name__ == "__main__":
    main()