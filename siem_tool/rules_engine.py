"""
Detection rules engine for SIEM Tool.
"""

import yaml
import sqlite3
import pandas as pd
from datetime import datetime, timedelta
from typing import Dict, List, Any, Optional
from pathlib import Path
import logging

logger = logging.getLogger(__name__)


class DetectionRule:
    """Represents a single detection rule."""
    
    def __init__(self, rule_dict: Dict[str, Any]):
        self.id = rule_dict['id']
        self.title = rule_dict['title']
        self.description = rule_dict['description']
        self.severity = rule_dict['severity']
        self.conditions = rule_dict['conditions']
        self.threshold = rule_dict.get('threshold', {})
        self.window = rule_dict.get('window', '10m')
        self.remediation = rule_dict.get('remediation', '')
        
    def evaluate(self, events_df: pd.DataFrame) -> List[Dict[str, Any]]:
        """Evaluate rule against events DataFrame and return alerts."""
        try:
            # Apply basic field filters
            filtered_df = self._apply_conditions(events_df)
            
            if filtered_df.empty:
                return []
            
            # Apply aggregation/threshold logic
            alerts = self._apply_threshold_logic(filtered_df)
            
            return alerts
            
        except Exception as e:
            logger.error(f"Error evaluating rule {self.id}: {e}")
            return []
    
    def _apply_conditions(self, df: pd.DataFrame) -> pd.DataFrame:
        """Apply field-based conditions to filter events."""
        filtered_df = df.copy()
        
        for field, condition in self.conditions.items():
            if field not in df.columns:
                continue
                
            if isinstance(condition, str):
                # Exact match
                filtered_df = filtered_df[filtered_df[field] == condition]
            elif isinstance(condition, list):
                # Multiple values (OR)
                filtered_df = filtered_df[filtered_df[field].isin(condition)]
            elif isinstance(condition, dict):
                # Complex conditions
                if 'contains' in condition:
                    filtered_df = filtered_df[
                        filtered_df[field].str.contains(condition['contains'], 
                                                      case=False, na=False)
                    ]
                elif 'regex' in condition:
                    filtered_df = filtered_df[
                        filtered_df[field].str.match(condition['regex'], na=False)
                    ]
                elif 'not' in condition:
                    # Negation
                    not_value = condition['not']
                    if isinstance(not_value, str):
                        filtered_df = filtered_df[filtered_df[field] != not_value]
                    elif isinstance(not_value, list):
                        filtered_df = filtered_df[~filtered_df[field].isin(not_value)]
        
        return filtered_df
    
    def _apply_threshold_logic(self, df: pd.DataFrame) -> List[Dict[str, Any]]:
        """Apply threshold and windowing logic to generate alerts."""
        alerts = []
        
        if not self.threshold:
            # No threshold - each matching event is an alert
            for _, event in df.iterrows():
                alerts.append(self._create_alert(event))
            return alerts
        
        # Parse window duration
        window_minutes = self._parse_window(self.window)
        window_delta = timedelta(minutes=window_minutes)
        
        # Group by specified fields
        group_by = self.threshold.get('group_by', ['host', 'user'])
        group_by = [col for col in group_by if col in df.columns]
        
        if not group_by:
            group_by = ['host']  # Fallback
        
        # Convert timestamp to datetime
        df['ts_dt'] = pd.to_datetime(df['ts'])
        
        # Group and check thresholds
        for group_values, group_df in df.groupby(group_by):
            if isinstance(group_values, str):
                group_values = [group_values]
            
            # Sort by timestamp
            group_df = group_df.sort_values('ts_dt')
            
            # Check threshold within sliding windows
            count_threshold = self.threshold.get('count', 10)
            
            for i, event in group_df.iterrows():
                event_time = event['ts_dt']
                window_start = event_time - window_delta
                
                # Count events in window
                window_events = group_df[
                    (group_df['ts_dt'] >= window_start) &
                    (group_df['ts_dt'] <= event_time)
                ]
                
                if len(window_events) >= count_threshold:
                    # Threshold exceeded - create alert
                    alert_data = event.copy()
                    alert_data['threshold_count'] = len(window_events)
                    alert_data['window_start'] = window_start.isoformat()
                    alert_data['window_end'] = event_time.isoformat()
                    
                    alerts.append(self._create_alert(alert_data))
                    break  # Only one alert per group per time period
        
        return alerts
    
    def _create_alert(self, event_data: Any) -> Dict[str, Any]:
        """Create an alert dictionary from event data."""
        if isinstance(event_data, pd.Series):
            event_dict = event_data.to_dict()
        else:
            event_dict = event_data
        
        return {
            'ts': event_dict.get('ts', datetime.now().isoformat()),
            'rule_id': self.id,
            'severity': self.severity,
            'title': self.title,
            'description': self.description,
            'host': event_dict.get('host'),
            'user': event_dict.get('user'),
            'metadata': {
                'rule_description': self.description,
                'remediation': self.remediation,
                'threshold_count': event_dict.get('threshold_count'),
                'window_start': event_dict.get('window_start'),
                'window_end': event_dict.get('window_end'),
                'event_action': event_dict.get('event_action'),
                'src_ip': event_dict.get('src_ip'),
                'process_name': event_dict.get('process_name'),
                'command_line': event_dict.get('command_line')
            }
        }
    
    def _parse_window(self, window_str: str) -> int:
        """Parse window string (e.g., '10m', '1h') to minutes."""
        window_str = window_str.lower().strip()
        
        if window_str.endswith('m'):
            return int(window_str[:-1])
        elif window_str.endswith('h'):
            return int(window_str[:-1]) * 60
        elif window_str.endswith('d'):
            return int(window_str[:-1]) * 60 * 24
        else:
            return int(window_str)  # Assume minutes


class RulesEngine:
    """Detection rules engine that loads and executes YAML rules."""
    
    def __init__(self, rules_directory: str):
        self.rules_directory = Path(rules_directory)
        self.rules: List[DetectionRule] = []
        self.load_rules()
    
    def load_rules(self):
        """Load all YAML rules from rules directory."""
        self.rules = []
        
        if not self.rules_directory.exists():
            logger.warning(f"Rules directory does not exist: {self.rules_directory}")
            return
        
        for rule_file in self.rules_directory.glob("*.yml"):
            try:
                with open(rule_file, 'r') as f:
                    rule_dict = yaml.safe_load(f)
                    rule = DetectionRule(rule_dict)
                    self.rules.append(rule)
                    logger.info(f"Loaded rule: {rule.id}")
            except Exception as e:
                logger.error(f"Failed to load rule {rule_file}: {e}")
        
        logger.info(f"Loaded {len(self.rules)} detection rules")
    
    def run_detection(self, db_path: str, 
                     start_time: Optional[datetime] = None,
                     end_time: Optional[datetime] = None) -> List[Dict[str, Any]]:
        """Run detection on events in database."""
        # Load events from database
        with sqlite3.connect(db_path) as conn:
            query = "SELECT * FROM events"
            params = []
            
            if start_time or end_time:
                conditions = []
                if start_time:
                    conditions.append("ts >= ?")
                    params.append(start_time.isoformat())
                if end_time:
                    conditions.append("ts <= ?")
                    params.append(end_time.isoformat())
                query += " WHERE " + " AND ".join(conditions)
            
            query += " ORDER BY ts"
            
            events_df = pd.read_sql_query(query, conn, params=params)
        
        if events_df.empty:
            logger.info("No events found for detection")
            return []
        
        logger.info(f"Running detection on {len(events_df)} events")
        
        all_alerts = []
        
        # Run each rule
        for rule in self.rules:
            try:
                alerts = rule.evaluate(events_df)
                all_alerts.extend(alerts)
                logger.info(f"Rule {rule.id} generated {len(alerts)} alerts")
            except Exception as e:
                logger.error(f"Error running rule {rule.id}: {e}")
        
        logger.info(f"Generated {len(all_alerts)} total alerts")
        return all_alerts
    
    def get_rule(self, rule_id: str) -> Optional[DetectionRule]:
        """Get a specific rule by ID."""
        for rule in self.rules:
            if rule.id == rule_id:
                return rule
        return None
    
    def list_rules(self) -> List[Dict[str, str]]:
        """List all loaded rules with basic info."""
        return [
            {
                'id': rule.id,
                'title': rule.title,
                'severity': rule.severity,
                'description': rule.description[:100] + "..." if len(rule.description) > 100 else rule.description
            }
            for rule in self.rules
        ]
