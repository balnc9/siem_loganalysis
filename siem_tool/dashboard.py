"""
Web dashboard for SIEM Tool.
"""

import json
import sqlite3
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Any

from flask import Flask, render_template, jsonify, request
import matplotlib
matplotlib.use('Agg')  # Use non-interactive backend
import matplotlib.pyplot as plt
import pandas as pd
from io import BytesIO
import base64
import logging

from .database import SIEMDatabase

logger = logging.getLogger(__name__)


def create_app(config: Dict[str, Any]) -> Flask:
    """Create and configure Flask application."""
    app = Flask(__name__, 
                template_folder='templates',
                static_folder='static')
    
    # Configuration
    app.config.update(config)
    
    # Database
    db = SIEMDatabase(config['database']['path'])
    
    @app.route('/')
    def index():
        """Dashboard home page."""
        return render_template('dashboard.html')
    
    @app.route('/api/stats')
    def api_stats():
        """API endpoint for dashboard statistics."""
        # Get today's stats by default
        today = datetime.now().date().isoformat()
        date_filter = request.args.get('date', today)
        
        try:
            stats = db.get_stats(date_filter)
            return jsonify(stats)
        except Exception as e:
            logger.error(f"Failed to get stats: {e}")
            return jsonify({'error': str(e)}), 500
    
    @app.route('/api/alerts')
    def api_alerts():
        """API endpoint for recent alerts."""
        limit = int(request.args.get('limit', 50))
        start_date = request.args.get('start_date')
        end_date = request.args.get('end_date')
        
        try:
            alerts = db.get_alerts(start_date, end_date, limit)
            
            # Parse metadata JSON
            for alert in alerts:
                if alert.get('metadata_json'):
                    try:
                        alert['metadata'] = json.loads(alert['metadata_json'])
                    except (json.JSONDecodeError, TypeError):
                        alert['metadata'] = {}
            
            return jsonify(alerts)
        except Exception as e:
            logger.error(f"Failed to get alerts: {e}")
            return jsonify({'error': str(e)}), 500
    
    @app.route('/api/events')
    def api_events():
        """API endpoint for recent events."""
        limit = int(request.args.get('limit', 100))
        start_date = request.args.get('start_date')
        end_date = request.args.get('end_date')
        
        try:
            events = db.get_events(start_date, end_date, limit)
            return jsonify(events)
        except Exception as e:
            logger.error(f"Failed to get events: {e}")
            return jsonify({'error': str(e)}), 500
    
    @app.route('/api/charts/alerts_by_time')
    def api_alerts_timeline():
        """API endpoint for alerts timeline chart."""
        hours = int(request.args.get('hours', 24))
        start_time = datetime.now() - timedelta(hours=hours)
        
        try:
            alerts = db.get_alerts(start_time.isoformat())
            
            # Group by hour
            hourly_counts = {}
            for alert in alerts:
                alert_time = datetime.fromisoformat(alert['ts'])
                hour_key = alert_time.replace(minute=0, second=0, microsecond=0)
                hourly_counts[hour_key] = hourly_counts.get(hour_key, 0) + 1
            
            # Fill in missing hours
            timeline = []
            current_hour = start_time.replace(minute=0, second=0, microsecond=0)
            end_hour = datetime.now().replace(minute=0, second=0, microsecond=0)
            
            while current_hour <= end_hour:
                timeline.append({
                    'time': current_hour.isoformat(),
                    'count': hourly_counts.get(current_hour, 0)
                })
                current_hour += timedelta(hours=1)
            
            return jsonify(timeline)
            
        except Exception as e:
            logger.error(f"Failed to get alerts timeline: {e}")
            return jsonify({'error': str(e)}), 500
    
    @app.route('/api/charts/alerts_by_rule')
    def api_alerts_by_rule():
        """API endpoint for alerts by rule chart."""
        days = int(request.args.get('days', 7))
        start_time = datetime.now() - timedelta(days=days)
        
        try:
            with sqlite3.connect(db.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute("""
                    SELECT rule_id, COUNT(*) as count
                    FROM alerts 
                    WHERE ts >= ?
                    GROUP BY rule_id
                    ORDER BY count DESC
                """, (start_time.isoformat(),))
                
                results = [{'rule': row[0], 'count': row[1]} for row in cursor.fetchall()]
                return jsonify(results)
                
        except Exception as e:
            logger.error(f"Failed to get alerts by rule: {e}")
            return jsonify({'error': str(e)}), 500
    
    @app.route('/api/charts/events_by_host')
    def api_events_by_host():
        """API endpoint for events by host chart."""
        days = int(request.args.get('days', 1))
        start_time = datetime.now() - timedelta(days=days)
        
        try:
            with sqlite3.connect(db.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute("""
                    SELECT host, COUNT(*) as count
                    FROM events 
                    WHERE ts >= ? AND host IS NOT NULL
                    GROUP BY host
                    ORDER BY count DESC
                    LIMIT 10
                """, (start_time.isoformat(),))
                
                results = [{'host': row[0], 'count': row[1]} for row in cursor.fetchall()]
                return jsonify(results)
                
        except Exception as e:
            logger.error(f"Failed to get events by host: {e}")
            return jsonify({'error': str(e)}), 500
    
    return app


# Dashboard is served through Flask templates
