"""
CLI interface for SIEM Tool.
"""

import argparse
import yaml
import logging
from datetime import datetime, date, timedelta
from pathlib import Path
import sys
import os

from .database import SIEMDatabase
from .ingest import LogIngestor, create_sample_data
from .rules_engine import RulesEngine
from .reporting import ReportGenerator
from .dashboard import create_app

logger = logging.getLogger(__name__)


def setup_logging(level: str = 'INFO'):
    """Setup logging configuration."""
    logging.basicConfig(
        level=getattr(logging, level.upper()),
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        handlers=[
            logging.StreamHandler(),
            logging.FileHandler('siem_tool.log')
        ]
    )


def load_config(config_path: str = 'config.yaml') -> dict:
    """Load configuration from YAML file."""
    if not Path(config_path).exists():
        logger.warning(f"Config file {config_path} not found, using defaults")
        return {
            'database': {'path': 'data/siem.db'},
            'inputs': {
                'windows': 'input/windows/',
                'linux': 'input/linux/'
            },
            'outputs': {
                'reports': 'reports/',
                'alerts': 'reports/alerts/'
            },
            'rules': {'directory': 'rules/'},
            'dashboard': {
                'host': '127.0.0.1',
                'port': 5000,
                'debug': False
            }
        }
    
    with open(config_path, 'r') as f:
        return yaml.safe_load(f)


def cmd_init(args):
    """Initialize SIEM database and directories."""
    config = load_config(args.config)
    
    # Ensure directories exist
    directories = [
        config['inputs']['windows'],
        config['inputs']['linux'],
        config['outputs']['reports'],
        config['outputs']['alerts'],
        config['rules']['directory'],
        str(Path(config['database']['path']).parent)
    ]
    
    for directory in directories:
        Path(directory).mkdir(parents=True, exist_ok=True)
        logger.info(f"Created directory: {directory}")
    
    # Initialize database
    db = SIEMDatabase(config['database']['path'])
    logger.info(f"Initialized database: {config['database']['path']}")
    
    # Create sample data if requested
    if args.sample_data:
        create_sample_data(config['inputs']['windows'])
        create_sample_data(config['inputs']['linux'])
        logger.info("Created sample data files")
    
    print("SIEM Tool initialized successfully")
    print(f"Database: {config['database']['path']}")
    print(f"Rules: {config['rules']['directory']}")
    print(f"Reports: {config['outputs']['reports']}")


def cmd_ingest(args):
    """Ingest log files."""
    config = load_config(args.config)
    
    db = SIEMDatabase(config['database']['path'])
    ingestor = LogIngestor(db)
    
    logger.info("Starting log ingestion")
    
    if args.windows_only:
        results = {'windows': ingestor.ingest_windows_logs(config['inputs']['windows']), 'linux': 0, 'total': 0}
        results['total'] = results['windows']
    elif args.linux_only:
        results = {'linux': ingestor.ingest_linux_logs(config['inputs']['linux']), 'windows': 0, 'total': 0}
        results['total'] = results['linux']
    else:
        results = ingestor.ingest_all(
            config['inputs']['windows'],
            config['inputs']['linux']
        )
    
    print("Ingestion complete")
    print(f"Windows events: {results['windows']}")
    print(f"Linux events: {results['linux']}")
    print(f"Total events: {results['total']}")


def cmd_detect(args):
    """Run detection rules."""
    config = load_config(args.config)
    
    db = SIEMDatabase(config['database']['path'])
    rules_engine = RulesEngine(config['rules']['directory'])
    
    # Parse date range
    start_time = None
    end_time = None
    
    if args.start_date:
        start_time = datetime.fromisoformat(args.start_date)
    if args.end_date:
        end_time = datetime.fromisoformat(args.end_date)
    elif not start_time:
        # Default to last 24 hours
        start_time = datetime.now() - timedelta(days=1)
    
    logger.info(f"Running detection from {start_time} to {end_time}")
    
    alerts = rules_engine.run_detection(config['database']['path'], start_time, end_time)
    
    # Store alerts in database
    for alert in alerts:
        db.insert_alert(alert)
    
    print("Detection complete")
    print(f"Alerts generated: {len(alerts)}")
    
    # Show alert summary
    if alerts:
        severity_counts = {}
        for alert in alerts:
            severity = alert['severity']
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
        
        print("Alert breakdown:")
        for severity, count in severity_counts.items():
            print(f"  {severity.upper()}: {count}")


def cmd_analyze(args):
    """Run full analysis pipeline (ingest + detect)."""
    print("Running full analysis pipeline")
    
    # Run ingestion
    args.windows_only = False
    args.linux_only = False
    cmd_ingest(args)
    
    # Run detection
    args.start_date = None
    args.end_date = None
    cmd_detect(args)
    
    print("Analysis pipeline complete")


def cmd_report(args):
    """Generate reports."""
    config = load_config(args.config)
    
    db = SIEMDatabase(config['database']['path'])
    report_generator = ReportGenerator(config['outputs']['reports'])
    
    # Determine report date
    report_date = args.date or date.today().isoformat()
    
    logger.info(f"Generating reports for {report_date}")
    
    # Get data for report
    stats = db.get_stats(report_date)
    alerts = db.get_alerts(
        start_date=f"{report_date} 00:00:00",
        end_date=f"{report_date} 23:59:59"
    )
    
    # Generate reports
    reports = report_generator.generate_all_reports(stats, alerts, report_date)
    
    print(f"Reports generated for {report_date}:")
    for report_type, path in reports.items():
        print(f"  {report_type.upper()}: {path}")


def cmd_dashboard(args):
    """Start web dashboard."""
    config = load_config(args.config)
    
    print("Starting SIEM Dashboard")
    print(f"URL: http://{config['dashboard']['host']}:{config['dashboard']['port']}")
    print("Press Ctrl+C to stop")
    
    app = create_app(config)
    app.run(
        host=config['dashboard']['host'],
        port=config['dashboard']['port'],
        debug=config['dashboard']['debug']
    )


def cmd_rules(args):
    """Manage detection rules."""
    config = load_config(args.config)
    
    rules_engine = RulesEngine(config['rules']['directory'])
    
    if args.list:
        rules = rules_engine.list_rules()
        print(f"Detection Rules ({len(rules)} loaded):")
        for rule in rules:
            print(f"  {rule['id']}: {rule['title']} [{rule['severity']}]")
    
    if args.rule_id:
        rule = rules_engine.get_rule(args.rule_id)
        if rule:
            print(f"Rule: {rule.id}")
            print(f"Title: {rule.title}")
            print(f"Severity: {rule.severity}")
            print(f"Description: {rule.description}")
            print(f"Conditions: {rule.conditions}")
            if rule.threshold:
                print(f"Threshold: {rule.threshold}")
            print(f"Window: {rule.window}")
        else:
            print(f"Rule {args.rule_id} not found")


def cmd_stats(args):
    """Show database statistics."""
    config = load_config(args.config)
    
    db = SIEMDatabase(config['database']['path'])
    
    # Get overall stats
    stats = db.get_stats()
    
    print("SIEM Database Statistics")
    print("=" * 30)
    print(f"Total Events: {stats['total_events']}")
    print(f"Total Alerts: {stats['total_alerts']}")
    
    if stats['alerts_by_severity']:
        print("\nAlerts by Severity:")
        for severity, count in stats['alerts_by_severity'].items():
            print(f"  {severity.upper()}: {count}")
    
    if stats['top_hosts']:
        print(f"\nTop {len(stats['top_hosts'])} Hosts by Events:")
        for host_info in stats['top_hosts']:
            print(f"  {host_info['host']}: {host_info['count']} events")
    
    if stats['top_users']:
        print(f"\nTop {len(stats['top_users'])} Users by Events:")
        for user_info in stats['top_users']:
            print(f"  {user_info['user']}: {user_info['count']} events")


def main():
    """Main CLI entry point."""
    parser = argparse.ArgumentParser(
        description='SIEM Log Analysis Tool',
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    parser.add_argument('--config', '-c', default='config.yaml',
                       help='Configuration file path')
    parser.add_argument('--verbose', '-v', action='store_true',
                       help='Enable verbose logging')
    
    subparsers = parser.add_subparsers(dest='command', help='Available commands')
    
    # Init command
    init_parser = subparsers.add_parser('init', help='Initialize SIEM database and directories')
    init_parser.add_argument('--sample-data', action='store_true',
                            help='Create sample data files for testing')
    
    # Ingest command
    ingest_parser = subparsers.add_parser('ingest', help='Ingest log files')
    ingest_parser.add_argument('--windows-only', action='store_true',
                              help='Ingest only Windows logs')
    ingest_parser.add_argument('--linux-only', action='store_true',
                              help='Ingest only Linux logs')
    
    # Detect command
    detect_parser = subparsers.add_parser('detect', help='Run detection rules')
    detect_parser.add_argument('--start-date', help='Start date (YYYY-MM-DD)')
    detect_parser.add_argument('--end-date', help='End date (YYYY-MM-DD)')
    
    # Analyze command (ingest + detect)
    analyze_parser = subparsers.add_parser('analyze', help='Run full analysis pipeline')
    
    # Report command
    report_parser = subparsers.add_parser('report', help='Generate reports')
    report_parser.add_argument('--date', help='Report date (YYYY-MM-DD), default: today')
    
    # Dashboard command
    dashboard_parser = subparsers.add_parser('dashboard', help='Start web dashboard')
    
    # Rules command
    rules_parser = subparsers.add_parser('rules', help='Manage detection rules')
    rules_parser.add_argument('--list', '-l', action='store_true',
                             help='List all rules')
    rules_parser.add_argument('--rule-id', help='Show details for specific rule')
    
    # Stats command
    stats_parser = subparsers.add_parser('stats', help='Show database statistics')
    
    args = parser.parse_args()
    
    # Setup logging
    setup_logging('DEBUG' if args.verbose else 'INFO')
    
    if not args.command:
        parser.print_help()
        return
    
    try:
        command_functions = {
            'init': cmd_init,
            'ingest': cmd_ingest,
            'detect': cmd_detect,
            'analyze': cmd_analyze,
            'report': cmd_report,
            'dashboard': cmd_dashboard,
            'rules': cmd_rules,
            'stats': cmd_stats
        }
        
        command_functions[args.command](args)
        
    except Exception as e:
        logger.error(f"Command failed: {e}")
        if args.verbose:
            import traceback
            traceback.print_exc()
        sys.exit(1)


if __name__ == '__main__':
    main()
