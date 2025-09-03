#!/usr/bin/env python3
"""
Demo script for the SIEM Log Analysis Tool.
Runs through the complete pipeline with test data.
"""

import subprocess
import sys
import time
from pathlib import Path

def run_command(cmd, description):
    """Run a command and handle errors."""
    print(f"\n[RUNNING] {description}")
    print(f"Command: {' '.join(cmd)}")
    
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, check=True)
        if result.stdout:
            print(result.stdout)
        return True
    except subprocess.CalledProcessError as e:
        print(f"ERROR: {e}")
        if e.stdout:
            print(f"Output: {e.stdout}")
        if e.stderr:
            print(f"Error: {e.stderr}")
        return False

def main():
    """Run the complete SIEM demo."""
    print("SIEM Log Analysis Tool - Demo")
    print("=" * 50)
    
    # Check if we're in the right directory
    if not Path('config.yaml').exists():
        print("ERROR: Please run this demo from the project root directory")
        sys.exit(1)
    
    # Step 1: Initialize the SIEM tool
    if not run_command([sys.executable, '-m', 'siem_tool', 'init', '--sample-data'], 
                      "Initializing SIEM database and creating sample data"):
        print("ERROR: Failed to initialize SIEM tool")
        return
    
    print("\nSIEM Tool initialized successfully!")
    
    # Step 2: Generate comprehensive test data
    print("\n[RUNNING] Generating comprehensive test data...")
    try:
        from siem_tool.test_data import generate_comprehensive_test_data
        total_events = generate_comprehensive_test_data()
        print(f"Generated {total_events} test events")
    except Exception as e:
        print(f"ERROR: Failed to generate test data: {e}")
        return
    
    # Step 3: Ingest the log data
    if not run_command([sys.executable, '-m', 'siem_tool', 'ingest'], 
                      "Ingesting log files"):
        print("ERROR: Failed to ingest logs")
        return
    
    # Step 4: Run detection rules
    if not run_command([sys.executable, '-m', 'siem_tool', 'detect'], 
                      "Running detection rules"):
        print("ERROR: Failed to run detection")
        return
    
    # Step 5: Show statistics
    if not run_command([sys.executable, '-m', 'siem_tool', 'stats'], 
                      "Showing database statistics"):
        print("ERROR: Failed to get stats")
        return
    
    # Step 6: List rules
    if not run_command([sys.executable, '-m', 'siem_tool', 'rules', '--list'], 
                      "Listing detection rules"):
        print("ERROR: Failed to list rules")
        return
    
    # Step 7: Generate reports
    if not run_command([sys.executable, '-m', 'siem_tool', 'report'], 
                      "Generating security reports"):
        print("ERROR: Failed to generate reports")
        return
    
    print("\nDemo completed successfully!")
    print("\nResults are available in:")
    print("  Reports: reports/")
    print("  Database: data/siem.db")
    print("  Logs: siem_tool.log")
    
    print("\nTo view the dashboard:")
    print("  python -m siem_tool dashboard")
    print("  Open: http://127.0.0.1:5000")

if __name__ == '__main__':
    main()
