"""
Database Management
Handles storage and retrieval of security data
"""

import sqlite3
import json
import logging
from datetime import datetime
from typing import List, Dict, Any, Optional
from contextlib import contextmanager

logger = logging.getLogger(__name__)

class Database:
    """SQLite database manager for security data"""
    
    def __init__(self, db_path: str = "security_data.db"):
        """Initialize database connection"""
        self.db_path = db_path
        self.init_database()
        logger.info(f"Database initialized: {db_path}")
    
    def init_database(self):
        """Create database tables if they don't exist"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            
            # CloudTrail events table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS cloudtrail_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_time TEXT NOT NULL,
                    event_name TEXT,
                    user_name TEXT,
                    source_ip TEXT,
                    user_agent TEXT,
                    aws_region TEXT,
                    event_source TEXT,
                    resources TEXT,
                    cloud_trail_event TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            
            # GuardDuty findings table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS guardduty_findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    finding_id TEXT UNIQUE,
                    detector_id TEXT,
                    type TEXT,
                    severity TEXT,
                    title TEXT,
                    description TEXT,
                    created_at TEXT,
                    updated_at TEXT,
                    service TEXT,
                    resource TEXT,
                    stored_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            
            # VPC Flow Logs table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS vpc_flow_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT,
                    account_id TEXT,
                    interface_id TEXT,
                    srcaddr TEXT,
                    dstaddr TEXT,
                    srcport TEXT,
                    dstport TEXT,
                    protocol TEXT,
                    packets TEXT,
                    bytes TEXT,
                    start TEXT,
                    end TEXT,
                    action TEXT,
                    flow_log_status TEXT,
                    stored_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            
            # Security alerts table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS security_alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    alert_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    risk_score INTEGER,
                    source_ip TEXT,
                    description TEXT,
                    indicators TEXT,
                    metadata TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    resolved BOOLEAN DEFAULT FALSE
                )
            """)
            
            # Create indexes for better performance
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_cloudtrail_time ON cloudtrail_events(event_time)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_cloudtrail_ip ON cloudtrail_events(source_ip)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_severity ON security_alerts(severity)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_type ON security_alerts(alert_type)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_vpc_srcaddr ON vpc_flow_logs(srcaddr)")
            
            conn.commit()
    
    @contextmanager
    def get_connection(self):
        """Get database connection with context manager"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row  # Enable column access by name
        try:
            yield conn
        finally:
            conn.close()
    
    def store_cloudtrail_events(self, events: List[Dict[str, Any]]) -> int:
        """Store CloudTrail events in database"""
        if not events:
            return 0
        
        with self.get_connection() as conn:
            cursor = conn.cursor()
            
            stored_count = 0
            for event in events:
                try:
                    cursor.execute("""
                        INSERT OR IGNORE INTO cloudtrail_events 
                        (event_time, event_name, user_name, source_ip, user_agent, 
                         aws_region, event_source, resources, cloud_trail_event)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """, (
                        event.get('event_time'),
                        event.get('event_name'),
                        event.get('user_name'),
                        event.get('source_ip'),
                        event.get('user_agent'),
                        event.get('aws_region'),
                        event.get('event_source'),
                        event.get('resources'),
                        event.get('cloud_trail_event')
                    ))
                    if cursor.rowcount > 0:
                        stored_count += 1
                except Exception as e:
                    logger.error(f"Failed to store CloudTrail event: {e}")
            
            conn.commit()
            logger.info(f"Stored {stored_count} CloudTrail events")
            return stored_count
    
    def store_guardduty_findings(self, findings: List[Dict[str, Any]]) -> int:
        """Store GuardDuty findings in database"""
        if not findings:
            return 0
        
        with self.get_connection() as conn:
            cursor = conn.cursor()
            
            stored_count = 0
            for finding in findings:
                try:
                    cursor.execute("""
                        INSERT OR REPLACE INTO guardduty_findings 
                        (finding_id, detector_id, type, severity, title, description,
                         created_at, updated_at, service, resource)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """, (
                        finding.get('finding_id'),
                        finding.get('detector_id'),
                        finding.get('type'),
                        finding.get('severity'),
                        finding.get('title'),
                        finding.get('description'),
                        finding.get('created_at'),
                        finding.get('updated_at'),
                        finding.get('service'),
                        finding.get('resource')
                    ))
                    stored_count += 1
                except Exception as e:
                    logger.error(f"Failed to store GuardDuty finding: {e}")
            
            conn.commit()
            logger.info(f"Stored {stored_count} GuardDuty findings")
            return stored_count
    
    def store_vpc_flow_logs(self, flow_logs: List[Dict[str, Any]]) -> int:
        """Store VPC Flow Logs in database"""
        if not flow_logs:
            return 0
        
        with self.get_connection() as conn:
            cursor = conn.cursor()
            
            stored_count = 0
            for log in flow_logs:
                try:
                    cursor.execute("""
                        INSERT INTO vpc_flow_logs 
                        (timestamp, account_id, interface_id, srcaddr, dstaddr, srcport,
                         dstport, protocol, packets, bytes, start, end, action, flow_log_status)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """, (
                        log.get('timestamp'),
                        log.get('account_id'),
                        log.get('interface_id'),
                        log.get('srcaddr'),
                        log.get('dstaddr'),
                        log.get('srcport'),
                        log.get('dstport'),
                        log.get('protocol'),
                        log.get('packets'),
                        log.get('bytes'),
                        log.get('start'),
                        log.get('end'),
                        log.get('action'),
                        log.get('flow_log_status')
                    ))
                    stored_count += 1
                except Exception as e:
                    logger.error(f"Failed to store VPC Flow Log: {e}")
            
            conn.commit()
            logger.info(f"Stored {stored_count} VPC Flow Log entries")
            return stored_count
    
    def store_security_alerts(self, alerts: List[Dict[str, Any]]) -> int:
        """Store security alerts in database"""
        if not alerts:
            return 0
        
        with self.get_connection() as conn:
            cursor = conn.cursor()
            
            stored_count = 0
            for alert in alerts:
                try:
                    cursor.execute("""
                        INSERT INTO security_alerts 
                        (alert_type, severity, risk_score, source_ip, description, indicators, metadata)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                    """, (
                        alert.get('alert_type'),
                        alert.get('severity'),
                        alert.get('risk_score'),
                        alert.get('source_ip'),
                        alert.get('description'),
                        json.dumps(alert.get('indicators', [])),
                        json.dumps({k: v for k, v in alert.items() if k not in 
                                  ['alert_type', 'severity', 'risk_score', 'source_ip', 'description', 'indicators']})
                    ))
                    stored_count += 1
                except Exception as e:
                    logger.error(f"Failed to store security alert: {e}")
            
            conn.commit()
            logger.info(f"Stored {stored_count} security alerts")
            return stored_count
    
    def get_recent_alerts(self, hours: int = 24, severity: Optional[str] = None) -> List[Dict[str, Any]]:
        """Get recent security alerts"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            
            query = """
                SELECT * FROM security_alerts 
                WHERE created_at >= datetime('now', '-{} hours')
            """.format(hours)
            
            params = []
            if severity:
                query += " AND severity = ?"
                params.append(severity)
            
            query += " ORDER BY created_at DESC"
            
            cursor.execute(query, params)
            rows = cursor.fetchall()
            
            alerts = []
            for row in rows:
                alert = dict(row)
                # Parse JSON fields
                alert['indicators'] = json.loads(alert.get('indicators', '[]'))
                alert['metadata'] = json.loads(alert.get('metadata', '{}'))
                alerts.append(alert)
            
            return alerts
    
    def get_dashboard_stats(self) -> Dict[str, Any]:
        """Get statistics for dashboard"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            
            stats = {}
            
            # Total alerts by severity
            cursor.execute("""
                SELECT severity, COUNT(*) as count 
                FROM security_alerts 
                WHERE created_at >= datetime('now', '-24 hours')
                GROUP BY severity
            """)
            stats['alerts_by_severity'] = {row['severity']: row['count'] for row in cursor.fetchall()}
            
            # Top source IPs
            cursor.execute("""
                SELECT source_ip, COUNT(*) as count 
                FROM security_alerts 
                WHERE source_ip IS NOT NULL 
                AND created_at >= datetime('now', '-24 hours')
                GROUP BY source_ip 
                ORDER BY count DESC 
                LIMIT 10
            """)
            stats['top_source_ips'] = [{'ip': row['source_ip'], 'count': row['count']} for row in cursor.fetchall()]
            
            # Alert types
            cursor.execute("""
                SELECT alert_type, COUNT(*) as count 
                FROM security_alerts 
                WHERE created_at >= datetime('now', '-24 hours')
                GROUP BY alert_type
            """)
            stats['alert_types'] = {row['alert_type']: row['count'] for row in cursor.fetchall()}
            
            # Recent activity counts
            cursor.execute("SELECT COUNT(*) as count FROM cloudtrail_events WHERE created_at >= datetime('now', '-24 hours')")
            stats['cloudtrail_events_24h'] = cursor.fetchone()['count']
            
            cursor.execute("SELECT COUNT(*) as count FROM guardduty_findings WHERE stored_at >= datetime('now', '-24 hours')")
            stats['guardduty_findings_24h'] = cursor.fetchone()['count']
            
            cursor.execute("SELECT COUNT(*) as count FROM vpc_flow_logs WHERE stored_at >= datetime('now', '-24 hours')")
            stats['vpc_logs_24h'] = cursor.fetchone()['count']
            
            return stats