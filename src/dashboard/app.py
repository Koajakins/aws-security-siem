"""
Flask Web Dashboard
Security monitoring dashboard with real-time visualization
"""

import json
import logging
from datetime import datetime, timedelta
from flask import Flask, render_template, jsonify, request
from storage.database import Database
from collectors.aws_collector import AWSCollector
from processors.security_analyzer import SecurityAnalyzer

logger = logging.getLogger(__name__)

def create_app(database: Database = None):
    """Create Flask application"""
    app = Flask(__name__)
    app.config['SECRET_KEY'] = 'dev-secret-key-change-in-production'
    
    # Initialize components
    db = database or Database()
    collector = AWSCollector()
    analyzer = SecurityAnalyzer()
    
    @app.route('/')
    def dashboard():
        """Main dashboard page"""
        return render_template('dashboard.html')
    
    @app.route('/cloudtrail')
    def cloudtrail():
        """CloudTrail activity page"""
        return render_template('cloudtrail.html')
    
    @app.route('/api/stats')
    def get_stats():
        """Get dashboard statistics"""
        try:
            stats = db.get_dashboard_stats()
            return jsonify(stats)
        except Exception as e:
            logger.error(f"Failed to get stats: {e}")
            return jsonify({'error': str(e)}), 500
    
    @app.route('/api/alerts')
    def get_alerts():
        """Get recent security alerts"""
        try:
            hours = request.args.get('hours', 24, type=int)
            severity = request.args.get('severity')
            
            alerts = db.get_recent_alerts(hours=hours, severity=severity)
            return jsonify(alerts)
        except Exception as e:
            logger.error(f"Failed to get alerts: {e}")
            return jsonify({'error': str(e)}), 500
    
    @app.route('/api/collect', methods=['POST'])
    def collect_data():
        """Trigger data collection from AWS"""
        try:
            # Collect data from AWS
            cloudtrail_events = collector.collect_cloudtrail_events(hours_back=1)
            guardduty_findings = collector.collect_guardduty_findings()
            vpc_flow_logs = collector.collect_vpc_flow_logs()
            
            # Collect additional security data
            security_groups = collector.collect_security_groups()
            iam_data = collector.collect_iam_users_and_policies()
            s3_data = collector.collect_s3_bucket_policies()
            
            # Collect new services
            config_data = collector.collect_config_compliance()
            inspector_data = collector.collect_inspector_findings()
            security_hub_data = collector.collect_security_hub_findings()
            access_analyzer_data = collector.collect_access_analyzer_findings()
            rds_data = collector.collect_rds_security_config()
            lambda_data = collector.collect_lambda_security_config()
            
            # Store raw data
            db.store_cloudtrail_events(cloudtrail_events)
            db.store_guardduty_findings(guardduty_findings)
            db.store_vpc_flow_logs(vpc_flow_logs)
            
            # Analyze for threats
            cloudtrail_alerts = analyzer.analyze_cloudtrail_events(cloudtrail_events)
            guardduty_alerts = analyzer.analyze_guardduty_findings(guardduty_findings)
            vpc_alerts = analyzer.analyze_vpc_flow_logs(vpc_flow_logs)
            
            # Analyze new data sources
            sg_alerts = analyzer.analyze_security_groups(security_groups)
            iam_alerts = analyzer.analyze_iam_data(iam_data)
            s3_alerts = analyzer.analyze_s3_data(s3_data)
            
            # Analyze additional services
            config_alerts = analyzer.analyze_config_compliance(config_data)
            inspector_alerts = analyzer.analyze_inspector_findings(inspector_data)
            security_hub_alerts = analyzer.analyze_security_hub_findings(security_hub_data)
            access_analyzer_alerts = analyzer.analyze_access_analyzer_findings(access_analyzer_data)
            rds_alerts = analyzer.analyze_rds_security_config(rds_data)
            lambda_alerts = analyzer.analyze_lambda_security_config(lambda_data)
            
            # Combine all alerts
            all_alerts = (cloudtrail_alerts + guardduty_alerts + vpc_alerts + 
                         sg_alerts + iam_alerts + s3_alerts + config_alerts +
                         inspector_alerts + security_hub_alerts + access_analyzer_alerts +
                         rds_alerts + lambda_alerts)
            
            # Correlate alerts
            correlated_alerts = analyzer.correlate_alerts(all_alerts)
            all_alerts.extend(correlated_alerts)
            
            # Store alerts
            db.store_security_alerts(all_alerts)
            
            return jsonify({
                'success': True,
                'collected': {
                    'cloudtrail_events': len(cloudtrail_events),
                    'guardduty_findings': len(guardduty_findings),
                    'vpc_flow_logs': len(vpc_flow_logs),
                    'security_groups': len(security_groups),
                    'iam_users': len(iam_data),
                    's3_buckets': len(s3_data),
                    'config_items': len(config_data),
                    'inspector_findings': len(inspector_data),
                    'security_hub_findings': len(security_hub_data),
                    'access_analyzer_findings': len(access_analyzer_data),
                    'rds_instances': len(rds_data),
                    'lambda_functions': len(lambda_data)
                },
                'alerts_generated': len(all_alerts)
            })
            
        except Exception as e:
            logger.error(f"Data collection failed: {e}")
            return jsonify({'error': str(e)}), 500
    
    @app.route('/api/cloudtrail')
    def get_cloudtrail_events():
        """Get CloudTrail events with filtering and pagination"""
        try:
            # Get query parameters
            limit = request.args.get('limit', 100, type=int)
            offset = request.args.get('offset', 0, type=int)
            user_filter = request.args.get('user')
            event_filter = request.args.get('event')
            source_ip_filter = request.args.get('source_ip')
            hours = request.args.get('hours', 24, type=int)
            
            with db.get_connection() as conn:
                cursor = conn.cursor()
                
                # Build query with filters
                query = """
                    SELECT * FROM cloudtrail_events 
                    WHERE event_time >= datetime('now', '-{} hours')
                """.format(hours)
                
                params = []
                
                if user_filter:
                    query += " AND user_name LIKE ?"
                    params.append(f'%{user_filter}%')
                
                if event_filter:
                    query += " AND event_name LIKE ?"
                    params.append(f'%{event_filter}%')
                
                if source_ip_filter:
                    query += " AND source_ip = ?"
                    params.append(source_ip_filter)
                
                query += " ORDER BY event_time DESC LIMIT ? OFFSET ?"
                params.extend([limit, offset])
                
                cursor.execute(query, params)
                events = [dict(row) for row in cursor.fetchall()]
                
                # Get total count for pagination
                count_query = query.replace("SELECT *", "SELECT COUNT(*)").split("ORDER BY")[0]
                cursor.execute(count_query, params[:-2])  # Remove limit/offset params
                total_count = cursor.fetchone()[0]
                
                return jsonify({
                    'events': events,
                    'total': total_count,
                    'limit': limit,
                    'offset': offset
                })
                
        except Exception as e:
            logger.error(f"Failed to get CloudTrail events: {e}")
            return jsonify({'error': str(e)}), 500
    
    @app.route('/api/cloudtrail/summary')
    def get_cloudtrail_summary():
        """Get CloudTrail activity summary"""
        try:
            with db.get_connection() as conn:
                cursor = conn.cursor()
                
                summary = {}
                
                # Top users
                cursor.execute("""
                    SELECT user_name, COUNT(*) as count 
                    FROM cloudtrail_events 
                    WHERE event_time >= datetime('now', '-24 hours')
                    AND user_name IS NOT NULL
                    GROUP BY user_name 
                    ORDER BY count DESC 
                    LIMIT 10
                """)
                summary['top_users'] = [{'user': row['user_name'], 'count': row['count']} 
                                      for row in cursor.fetchall()]
                
                # Top events
                cursor.execute("""
                    SELECT event_name, COUNT(*) as count 
                    FROM cloudtrail_events 
                    WHERE event_time >= datetime('now', '-24 hours')
                    AND event_name IS NOT NULL
                    GROUP BY event_name 
                    ORDER BY count DESC 
                    LIMIT 10
                """)
                summary['top_events'] = [{'event': row['event_name'], 'count': row['count']} 
                                       for row in cursor.fetchall()]
                
                # Top source IPs
                cursor.execute("""
                    SELECT source_ip, COUNT(*) as count 
                    FROM cloudtrail_events 
                    WHERE event_time >= datetime('now', '-24 hours')
                    AND source_ip IS NOT NULL
                    GROUP BY source_ip 
                    ORDER BY count DESC 
                    LIMIT 10
                """)
                summary['top_source_ips'] = [{'ip': row['source_ip'], 'count': row['count']} 
                                           for row in cursor.fetchall()]
                
                # Activity by hour
                cursor.execute("""
                    SELECT 
                        strftime('%H', event_time) as hour,
                        COUNT(*) as count
                    FROM cloudtrail_events 
                    WHERE event_time >= datetime('now', '-24 hours')
                    GROUP BY hour
                    ORDER BY hour
                """)
                summary['activity_by_hour'] = [{'hour': int(row['hour']), 'count': row['count']} 
                                             for row in cursor.fetchall()]
                
                # Event sources
                cursor.execute("""
                    SELECT event_source, COUNT(*) as count 
                    FROM cloudtrail_events 
                    WHERE event_time >= datetime('now', '-24 hours')
                    AND event_source IS NOT NULL
                    GROUP BY event_source 
                    ORDER BY count DESC 
                    LIMIT 10
                """)
                summary['top_event_sources'] = [{'source': row['event_source'], 'count': row['count']} 
                                              for row in cursor.fetchall()]
                
                return jsonify(summary)
                
        except Exception as e:
            logger.error(f"Failed to get CloudTrail summary: {e}")
            return jsonify({'error': str(e)}), 500
    
    @app.route('/api/alerts/<int:alert_id>/resolve', methods=['POST'])
    def resolve_alert(alert_id):
        """Mark an alert as resolved"""
        try:
            with db.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(
                    "UPDATE security_alerts SET resolved = TRUE WHERE id = ?",
                    (alert_id,)
                )
                conn.commit()
            
            return jsonify({'success': True})
        except Exception as e:
            logger.error(f"Failed to resolve alert {alert_id}: {e}")
            return jsonify({'error': str(e)}), 500
    
    @app.errorhandler(404)
    def not_found(error):
        return jsonify({'error': 'Not found'}), 404
    
    @app.errorhandler(500)
    def internal_error(error):
        return jsonify({'error': 'Internal server error'}), 500
    
    return app