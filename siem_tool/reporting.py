"""
Generate HTML reports and CSV exports.
"""

import csv
import json
from datetime import datetime, date
from pathlib import Path
from typing import Dict, List, Any, Optional
import logging

from jinja2 import Template

logger = logging.getLogger(__name__)


class ReportGenerator:
    """Generates various types of reports from SIEM data."""
    
    def __init__(self, output_dir: str):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
    
    def generate_daily_report(self, 
                            stats: Dict[str, Any], 
                            alerts: List[Dict[str, Any]], 
                            report_date: str) -> str:
        """Generate a daily HTML report."""
        
        html_template = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>SIEM Daily Report - {{ report_date }}</title>
    <style>
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            margin: 0;
            padding: 20px;
            background-color: #f5f5f5;
            color: #333;
        }
        .container {
            max-width: 1200px;
            margin: 0 auto;
            background: white;
            padding: 30px;
            border-radius: 8px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
        }
        .header {
            text-align: center;
            border-bottom: 2px solid #eee;
            padding-bottom: 20px;
            margin-bottom: 30px;
        }
        .header h1 {
            color: #2c3e50;
            margin: 0;
        }
        .header p {
            color: #7f8c8d;
            margin: 10px 0 0 0;
        }
        .summary {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin-bottom: 40px;
        }
        .metric-card {
            background: #f8f9fa;
            padding: 20px;
            border-radius: 6px;
            border-left: 4px solid #3498db;
            text-align: center;
        }
        .metric-card.high { border-left-color: #e74c3c; }
        .metric-card.medium { border-left-color: #f39c12; }
        .metric-card.success { border-left-color: #27ae60; }
        .metric-number {
            font-size: 2em;
            font-weight: bold;
            color: #2c3e50;
            margin: 0;
        }
        .metric-label {
            color: #7f8c8d;
            font-size: 0.9em;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }
        .section {
            margin-bottom: 40px;
        }
        .section h2 {
            color: #2c3e50;
            border-bottom: 1px solid #eee;
            padding-bottom: 10px;
        }
        .alerts-table {
            width: 100%;
            border-collapse: collapse;
            margin-top: 20px;
        }
        .alerts-table th,
        .alerts-table td {
            padding: 12px;
            text-align: left;
            border-bottom: 1px solid #eee;
        }
        .alerts-table th {
            background-color: #f8f9fa;
            font-weight: 600;
            color: #2c3e50;
        }
        .severity {
            padding: 4px 8px;
            border-radius: 12px;
            font-size: 0.8em;
            font-weight: bold;
            text-transform: uppercase;
        }
        .severity.high {
            background-color: #fee;
            color: #c53030;
        }
        .severity.medium {
            background-color: #fffbeb;
            color: #d69e2e;
        }
        .severity.low {
            background-color: #f0fff4;
            color: #38a169;
        }
        .top-lists {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 30px;
        }
        .top-list {
            background: #f8f9fa;
            padding: 20px;
            border-radius: 6px;
        }
        .top-list h3 {
            margin-top: 0;
            color: #2c3e50;
        }
        .top-item {
            display: flex;
            justify-content: space-between;
            padding: 8px 0;
            border-bottom: 1px solid #eee;
        }
        .top-item:last-child {
            border-bottom: none;
        }
        .no-alerts {
            text-align: center;
            color: #27ae60;
            font-style: italic;
            padding: 40px;
            background: #f0fff4;
            border-radius: 6px;
        }
        .remediation {
            background: #fff3cd;
            border: 1px solid #ffeaa7;
            border-radius: 6px;
            padding: 15px;
            margin-top: 10px;
        }
        .remediation h4 {
            margin: 0 0 10px 0;
            color: #856404;
        }
        .remediation pre {
            white-space: pre-wrap;
            margin: 0;
            color: #856404;
            font-family: inherit;
            font-size: 0.9em;
            line-height: 1.4;
        }
        .footer {
            text-align: center;
            margin-top: 40px;
            padding-top: 20px;
            border-top: 1px solid #eee;
            color: #7f8c8d;
            font-size: 0.9em;
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>SIEM Daily Security Report</h1>
            <p>{{ report_date }} | Generated {{ generation_time }}</p>
        </div>

        <div class="summary">
            <div class="metric-card success">
                <div class="metric-number">{{ stats.total_events }}</div>
                <div class="metric-label">Total Events</div>
            </div>
            <div class="metric-card {% if stats.total_alerts > 0 %}high{% else %}success{% endif %}">
                <div class="metric-number">{{ stats.total_alerts }}</div>
                <div class="metric-label">Total Alerts</div>
            </div>
            <div class="metric-card {% if stats.alerts_by_severity.high > 0 %}high{% elif stats.alerts_by_severity.medium > 0 %}medium{% else %}success{% endif %}">
                <div class="metric-number">{{ stats.alerts_by_severity.high|default(0) }}</div>
                <div class="metric-label">High Severity</div>
            </div>
            <div class="metric-card {% if stats.alerts_by_severity.medium > 0 %}medium{% else %}success{% endif %}">
                <div class="metric-number">{{ stats.alerts_by_severity.medium|default(0) }}</div>
                <div class="metric-label">Medium Severity</div>
            </div>
        </div>

        <div class="top-lists">
            <div class="top-list">
                <h3>Top Hosts by Events</h3>
                {% for host in stats.top_hosts[:5] %}
                <div class="top-item">
                    <span>{{ host.host or 'Unknown' }}</span>
                    <span><strong>{{ host.count }}</strong></span>
                </div>
                {% else %}
                <div class="top-item">
                    <span style="color: #7f8c8d; font-style: italic;">No data available</span>
                </div>
                {% endfor %}
            </div>
            
            <div class="top-list">
                <h3>Top Users by Events</h3>
                {% for user in stats.top_users[:5] %}
                <div class="top-item">
                    <span>{{ user.user or 'Unknown' }}</span>
                    <span><strong>{{ user.count }}</strong></span>
                </div>
                {% else %}
                <div class="top-item">
                    <span style="color: #7f8c8d; font-style: italic;">No data available</span>
                </div>
                {% endfor %}
            </div>
        </div>

        <div class="section">
            <h2>Security Alerts</h2>
            {% if alerts %}
            <table class="alerts-table">
                <thead>
                    <tr>
                        <th>Time</th>
                        <th>Severity</th>
                        <th>Rule</th>
                        <th>Host</th>
                        <th>User</th>
                        <th>Description</th>
                    </tr>
                </thead>
                <tbody>
                    {% for alert in alerts %}
                    <tr>
                        <td>{{ alert.ts[:19] }}</td>
                        <td><span class="severity {{ alert.severity }}">{{ alert.severity }}</span></td>
                        <td><strong>{{ alert.rule_id }}</strong></td>
                        <td>{{ alert.host or '-' }}</td>
                        <td>{{ alert.user or '-' }}</td>
                        <td>{{ alert.title }}</td>
                    </tr>
                    <tr>
                        <td colspan="6">
                            <div class="remediation">
                                <h4>Recommended Actions:</h4>
                                <pre>{{ alert.metadata_json|from_json|attr('remediation') or 'No specific remediation steps provided.' }}</pre>
                            </div>
                        </td>
                    </tr>
                    {% endfor %}
                </tbody>
            </table>
            {% else %}
            <div class="no-alerts">
                ✅ No security alerts detected for this period
            </div>
            {% endif %}
        </div>

        <div class="footer">
            <p>This report was automatically generated by SIEM Log Analysis Tool</p>
        </div>
    </div>
</body>
</html>
        """
        
        template = Template(html_template)
        
        # Add custom filter to parse JSON in template
        def from_json(value):
            try:
                return json.loads(value) if isinstance(value, str) else value
            except:
                return {}
        
        template.globals['from_json'] = from_json
        
        html_content = template.render(
            report_date=report_date,
            generation_time=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            stats=stats,
            alerts=alerts
        )
        
        # Save report
        report_filename = f"daily_{report_date}.html"
        report_path = self.output_dir / report_filename
        
        with open(report_path, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        logger.info(f"Generated daily report: {report_path}")
        return str(report_path)
    
    def export_alerts_csv(self, alerts: List[Dict[str, Any]], report_date: str) -> str:
        """Export alerts to CSV format."""
        csv_filename = f"daily_alerts_{report_date}.csv"
        csv_path = self.output_dir / csv_filename
        
        if not alerts:
            # Create empty CSV with headers
            with open(csv_path, 'w', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)
                writer.writerow([
                    'Timestamp', 'Rule ID', 'Severity', 'Title', 'Host', 
                    'User', 'Description', 'Remediation'
                ])
            logger.info(f"Exported empty alerts CSV: {csv_path}")
            return str(csv_path)
        
        with open(csv_path, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            
            # Write header
            writer.writerow([
                'Timestamp', 'Rule ID', 'Severity', 'Title', 'Host', 
                'User', 'Description', 'Remediation'
            ])
            
            # Write alert data
            for alert in alerts:
                metadata = {}
                if alert.get('metadata_json'):
                    try:
                        metadata = json.loads(alert['metadata_json'])
                    except (json.JSONDecodeError, TypeError):
                        pass
                
                writer.writerow([
                    alert.get('ts', ''),
                    alert.get('rule_id', ''),
                    alert.get('severity', ''),
                    alert.get('title', ''),
                    alert.get('host', ''),
                    alert.get('user', ''),
                    alert.get('description', ''),
                    metadata.get('remediation', '')
                ])
        
        logger.info(f"Exported {len(alerts)} alerts to CSV: {csv_path}")
        return str(csv_path)
    
    def generate_summary_report(self, 
                              stats: Dict[str, Any], 
                              alerts: List[Dict[str, Any]], 
                              report_date: str) -> str:
        """Generate a text summary report."""
        
        summary_lines = [
            f"SIEM Daily Summary Report - {report_date}",
            "=" * 50,
            "",
            f"📊 STATISTICS:",
            f"  Total Events Processed: {stats['total_events']}",
            f"  Total Alerts Generated: {stats['total_alerts']}",
            "",
            f"🚨 ALERTS BY SEVERITY:",
            f"  High:   {stats['alerts_by_severity'].get('high', 0)}",
            f"  Medium: {stats['alerts_by_severity'].get('medium', 0)}",
            f"  Low:    {stats['alerts_by_severity'].get('low', 0)}",
            "",
        ]
        
        if stats['top_hosts']:
            summary_lines.extend([
                f"🖥️  TOP HOSTS BY ACTIVITY:",
                *[f"  {host['host']}: {host['count']} events" for host in stats['top_hosts'][:5]],
                "",
            ])
        
        if stats['top_users']:
            summary_lines.extend([
                f"👤 TOP USERS BY ACTIVITY:",
                *[f"  {user['user']}: {user['count']} events" for user in stats['top_users'][:5]],
                "",
            ])
        
        if alerts:
            summary_lines.extend([
                f"⚠️  SECURITY ALERTS:",
                *[f"  [{alert['severity'].upper()}] {alert['title']} - {alert.get('host', 'Unknown')} - {alert.get('user', 'Unknown')}" for alert in alerts[:10]],
            ])
            
            if len(alerts) > 10:
                summary_lines.append(f"  ... and {len(alerts) - 10} more alerts")
        else:
            summary_lines.extend([
                f"✅ No security alerts detected for this period."
            ])
        
        summary_lines.extend([
            "",
            f"Report generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            "Generated by SIEM Log Analysis Tool"
        ])
        
        summary_text = "\n".join(summary_lines)
        
        # Save summary
        summary_filename = f"summary_{report_date}.txt"
        summary_path = self.output_dir / summary_filename
        
        with open(summary_path, 'w', encoding='utf-8') as f:
            f.write(summary_text)
        
        logger.info(f"Generated summary report: {summary_path}")
        return str(summary_path)
    
    def generate_all_reports(self, 
                           stats: Dict[str, Any], 
                           alerts: List[Dict[str, Any]], 
                           report_date: str = None) -> Dict[str, str]:
        """Generate all report types."""
        if report_date is None:
            report_date = date.today().isoformat()
        
        logger.info(f"Generating reports for {report_date}")
        
        reports = {}
        
        try:
            reports['html'] = self.generate_daily_report(stats, alerts, report_date)
        except Exception as e:
            logger.error(f"Failed to generate HTML report: {e}")
        
        try:
            reports['csv'] = self.export_alerts_csv(alerts, report_date)
        except Exception as e:
            logger.error(f"Failed to generate CSV export: {e}")
        
        try:
            reports['summary'] = self.generate_summary_report(stats, alerts, report_date)
        except Exception as e:
            logger.error(f"Failed to generate summary report: {e}")
        
        return reports
