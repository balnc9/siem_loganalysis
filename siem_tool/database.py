"""
Database operations for SIEM Tool.
"""

import sqlite3
import json
from datetime import datetime
from typing import Dict, List, Optional, Any
import logging

logger = logging.getLogger(__name__)


class SIEMDatabase:
    """SQLite database manager for SIEM events and alerts."""
    
    def __init__(self, db_path: str):
        self.db_path = db_path
        self.init_database()
    
    def init_database(self):
        """Initialize database with required tables."""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            
            # Events table - normalized log events
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    host TEXT,
                    os TEXT CHECK(os IN ('windows', 'linux')),
                    user TEXT,
                    event_action TEXT,
                    process_name TEXT,
                    command_line TEXT,
                    src_ip TEXT,
                    dest_ip TEXT,
                    status TEXT CHECK(status IN ('success', 'failure')),
                    raw_json TEXT,
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
                )
            """)
            
            # Alerts table - detection rule matches
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    severity TEXT CHECK(severity IN ('low', 'medium', 'high')),
                    title TEXT NOT NULL,
                    description TEXT,
                    host TEXT,
                    user TEXT,
                    metadata_json TEXT,
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
                )
            """)
            
            # Create indexes for better query performance
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_events_host ON events(host)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_events_user ON events(user)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_events_action ON events(event_action)")
            
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_rule_id ON alerts(rule_id)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_host ON alerts(host)")
            
            conn.commit()
            logger.info("Database initialized successfully")
    
    def insert_event(self, event: Dict[str, Any]) -> int:
        """Insert a normalized event into the database."""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            
            cursor.execute("""
                INSERT INTO events (
                    ts, host, os, user, event_action, process_name, 
                    command_line, src_ip, dest_ip, status, raw_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                event.get('ts'),
                event.get('host'),
                event.get('os'),
                event.get('user'),
                event.get('event_action'),
                event.get('process_name'),
                event.get('command_line'),
                event.get('src_ip'),
                event.get('dest_ip'),
                event.get('status'),
                json.dumps(event.get('raw', {}))
            ))
            
            return cursor.lastrowid
    
    def insert_alert(self, alert: Dict[str, Any]) -> int:
        """Insert an alert into the database."""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            
            cursor.execute("""
                INSERT INTO alerts (
                    ts, rule_id, severity, title, description, 
                    host, user, metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                alert.get('ts'),
                alert.get('rule_id'),
                alert.get('severity'),
                alert.get('title'),
                alert.get('description'),
                alert.get('host'),
                alert.get('user'),
                json.dumps(alert.get('metadata', {}))
            ))
            
            return cursor.lastrowid
    
    def get_events(self, start_date: str = None, end_date: str = None, 
                   limit: int = None) -> List[Dict[str, Any]]:
        """Retrieve events with optional date filtering."""
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            
            query = "SELECT * FROM events"
            params = []
            
            conditions = []
            if start_date:
                conditions.append("ts >= ?")
                params.append(start_date)
            if end_date:
                conditions.append("ts <= ?")
                params.append(end_date)
            
            if conditions:
                query += " WHERE " + " AND ".join(conditions)
            
            query += " ORDER BY ts DESC"
            
            if limit:
                query += " LIMIT ?"
                params.append(limit)
            
            cursor.execute(query, params)
            return [dict(row) for row in cursor.fetchall()]
    
    def get_alerts(self, start_date: str = None, end_date: str = None, 
                   limit: int = None) -> List[Dict[str, Any]]:
        """Retrieve alerts with optional date filtering."""
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            
            query = "SELECT * FROM alerts"
            params = []
            
            conditions = []
            if start_date:
                conditions.append("ts >= ?")
                params.append(start_date)
            if end_date:
                conditions.append("ts <= ?")
                params.append(end_date)
            
            if conditions:
                query += " WHERE " + " AND ".join(conditions)
            
            query += " ORDER BY ts DESC"
            
            if limit:
                query += " LIMIT ?"
                params.append(limit)
            
            cursor.execute(query, params)
            return [dict(row) for row in cursor.fetchall()]
    
    def get_stats(self, date: str = None) -> Dict[str, Any]:
        """Get summary statistics for events and alerts."""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            
            date_filter = ""
            params = []
            if date:
                date_filter = "WHERE date(ts) = ?"
                params = [date]
            
            # Event stats
            cursor.execute(f"SELECT COUNT(*) FROM events {date_filter}", params)
            total_events = cursor.fetchone()[0]
            
            cursor.execute(f"SELECT COUNT(*) FROM alerts {date_filter}", params)
            total_alerts = cursor.fetchone()[0]
            
            # Top hosts with events
            cursor.execute(f"""
                SELECT host, COUNT(*) as count 
                FROM events {date_filter}
                GROUP BY host 
                ORDER BY count DESC 
                LIMIT 10
            """, params)
            top_hosts = [{"host": row[0], "count": row[1]} for row in cursor.fetchall()]
            
            # Top users with events
            user_query = f"""
                SELECT user, COUNT(*) as count 
                FROM events 
                WHERE user IS NOT NULL{' AND date(ts) = ?' if date else ''}
                GROUP BY user 
                ORDER BY count DESC 
                LIMIT 10
            """
            cursor.execute(user_query, params)
            top_users = [{"user": row[0], "count": row[1]} for row in cursor.fetchall()]
            
            # Alerts by severity
            severity_query = f"""
                SELECT severity, COUNT(*) as count 
                FROM alerts{' WHERE date(ts) = ?' if date else ''}
                GROUP BY severity
            """
            cursor.execute(severity_query, params)
            alerts_by_severity = {row[0]: row[1] for row in cursor.fetchall()}
            
            return {
                "total_events": total_events,
                "total_alerts": total_alerts,
                "top_hosts": top_hosts,
                "top_users": top_users,
                "alerts_by_severity": alerts_by_severity
            }
