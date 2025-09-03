"""
Log ingestion for SIEM Tool.
"""

import os
import json
from pathlib import Path
from typing import List, Dict, Any, Optional
import logging

from .normalizer import LogNormalizerFactory
from .database import SIEMDatabase

logger = logging.getLogger(__name__)


class LogIngestor:
    """Handles ingestion of log files from input directories."""
    
    def __init__(self, db: SIEMDatabase):
        self.db = db
    
    def ingest_windows_logs(self, input_dir: str) -> int:
        """Ingest Windows Event Log JSON files."""
        input_path = Path(input_dir)
        if not input_path.exists():
            logger.warning(f"Windows input directory does not exist: {input_path}")
            return 0
        
        normalizer = LogNormalizerFactory.create_normalizer('windows')
        ingested_count = 0
        
        for log_file in input_path.glob("*.json"):
            try:
                logger.info(f"Processing Windows log file: {log_file}")
                
                with open(log_file, 'r', encoding='utf-8') as f:
                    # Handle both single JSON objects and JSON Lines format
                    content = f.read().strip()
                    
                    if content.startswith('['):
                        # JSON array
                        events = json.loads(content)
                    elif content.startswith('{'):
                        # Single JSON object
                        events = [json.loads(content)]
                    else:
                        # JSON Lines format
                        events = []
                        for line in content.split('\n'):
                            if line.strip():
                                events.append(json.loads(line))
                
                for event_json in events:
                    # Convert back to JSON string for normalizer
                    raw_log = json.dumps(event_json)
                    normalized = normalizer.normalize(raw_log)
                    
                    if normalized:
                        self.db.insert_event(normalized)
                        ingested_count += 1
                    else:
                        logger.warning(f"Failed to normalize event from {log_file}")
                        
            except Exception as e:
                logger.error(f"Error processing Windows log file {log_file}: {e}")
                continue
        
        logger.info(f"Ingested {ingested_count} Windows events")
        return ingested_count
    
    def ingest_linux_logs(self, input_dir: str) -> int:
        """Ingest Linux syslog/auth.log files."""
        input_path = Path(input_dir)
        if not input_path.exists():
            logger.warning(f"Linux input directory does not exist: {input_path}")
            return 0
        
        normalizer = LogNormalizerFactory.create_normalizer('linux')
        ingested_count = 0
        
        # Common Linux log files to process
        log_patterns = ["*.log", "auth.log*", "syslog*", "messages*", "secure*"]
        
        for pattern in log_patterns:
            for log_file in input_path.glob(pattern):
                try:
                    logger.info(f"Processing Linux log file: {log_file}")
                    
                    with open(log_file, 'r', encoding='utf-8', errors='ignore') as f:
                        for line_num, line in enumerate(f, 1):
                            line = line.strip()
                            if not line:
                                continue
                            
                            normalized = normalizer.normalize(line)
                            
                            if normalized:
                                self.db.insert_event(normalized)
                                ingested_count += 1
                            else:
                                # Log at debug level to avoid spam
                                logger.debug(f"Failed to normalize line {line_num} in {log_file}")
                        
                except Exception as e:
                    logger.error(f"Error processing Linux log file {log_file}: {e}")
                    continue
        
        logger.info(f"Ingested {ingested_count} Linux events")
        return ingested_count
    
    def ingest_all(self, windows_dir: str, linux_dir: str) -> Dict[str, int]:
        """Ingest logs from both Windows and Linux directories."""
        logger.info("Starting log ingestion process")
        
        windows_count = self.ingest_windows_logs(windows_dir)
        linux_count = self.ingest_linux_logs(linux_dir)
        
        total_count = windows_count + linux_count
        logger.info(f"Total ingestion complete: {total_count} events ({windows_count} Windows, {linux_count} Linux)")
        
        return {
            'windows': windows_count,
            'linux': linux_count,
            'total': total_count
        }


class EVTXConverter:
    """Helper class to convert EVTX files to JSON using external tools."""
    
    def __init__(self):
        self.available_tools = self._check_available_tools()
    
    def _check_available_tools(self) -> List[str]:
        """Check which EVTX conversion tools are available."""
        tools = []
        
        # Check for evtx_dump (python-evtx)
        try:
            import evtx
            tools.append('python-evtx')
        except ImportError:
            pass
        
        return tools
    
    def convert_evtx_to_json(self, evtx_file: str, output_file: str) -> bool:
        """Convert EVTX file to JSON format."""
        if 'python-evtx' not in self.available_tools:
            logger.error("No EVTX conversion tools available. Please install python-evtx package.")
            return False
        
        try:
            import evtx
            
            logger.info(f"Converting EVTX file {evtx_file} to JSON")
            
            events = []
            with evtx.Evtx(evtx_file) as log:
                for record in log.records():
                    try:
                        # Convert to dictionary
                        event_xml = record.xml()
                        # For now, store XML as string - could parse to dict if needed
                        event_dict = {
                            'record_num': record.record_num(),
                            'timestamp': record.timestamp().isoformat(),
                            'xml': event_xml
                        }
                        events.append(event_dict)
                    except Exception as e:
                        logger.warning(f"Failed to process EVTX record: {e}")
                        continue
            
            # Write to JSON file
            with open(output_file, 'w', encoding='utf-8') as f:
                json.dump(events, f, indent=2, ensure_ascii=False)
            
            logger.info(f"Converted {len(events)} events to {output_file}")
            return True
            
        except Exception as e:
            logger.error(f"Failed to convert EVTX file {evtx_file}: {e}")
            return False
    
    def batch_convert(self, evtx_dir: str, output_dir: str) -> int:
        """Convert all EVTX files in a directory to JSON."""
        evtx_path = Path(evtx_dir)
        output_path = Path(output_dir)
        
        if not evtx_path.exists():
            logger.error(f"EVTX directory does not exist: {evtx_path}")
            return 0
        
        output_path.mkdir(parents=True, exist_ok=True)
        
        converted_count = 0
        for evtx_file in evtx_path.glob("*.evtx"):
            output_file = output_path / f"{evtx_file.stem}.json"
            
            if self.convert_evtx_to_json(str(evtx_file), str(output_file)):
                converted_count += 1
        
        logger.info(f"Converted {converted_count} EVTX files to JSON")
        return converted_count


def create_sample_data(output_dir: str) -> None:
    """Create sample log data for testing purposes."""
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)
    
    # Sample Windows events
    windows_events = [
        {
            "Event": {
                "System": {
                    "EventID": 4625,
                    "TimeCreated": {"@SystemTime": "2024-01-15T10:30:00Z"},
                    "Computer": "WORKSTATION01"
                },
                "EventData": {
                    "TargetUserName": "admin",
                    "IpAddress": "192.168.1.100",
                    "WorkstationName": "ATTACKER-PC"
                }
            }
        },
        {
            "Event": {
                "System": {
                    "EventID": 4688,
                    "TimeCreated": {"@SystemTime": "2024-01-15T10:35:00Z"},
                    "Computer": "WORKSTATION01"
                },
                "EventData": {
                    "SubjectUserName": "user01",
                    "NewProcessName": "C:\\Windows\\System32\\powershell.exe",
                    "CommandLine": "powershell.exe -EncodedCommand UABvAHcAZQByAFMAaABlAGwAbAA="
                }
            }
        }
    ]
    
    with open(output_path / "windows_sample.json", 'w') as f:
        json.dump(windows_events, f, indent=2)
    
    # Sample Linux logs
    linux_logs = [
        "Jan 15 10:30:01 server01 sshd[1234]: Failed password for admin from 192.168.1.100 port 22 ssh2",
        "Jan 15 10:30:02 server01 sshd[1234]: Failed password for admin from 192.168.1.100 port 22 ssh2",
        "Jan 15 10:30:03 server01 sshd[1234]: Failed password for admin from 192.168.1.100 port 22 ssh2",
        "Jan 15 10:35:00 server01 sudo: user01 : TTY=pts/0 ; PWD=/home/user01 ; USER=root ; COMMAND=/bin/cat /etc/shadow",
        "Jan 15 10:40:00 server01 systemd[1]: Stopped auditd.service"
    ]
    
    with open(output_path / "linux_sample.log", 'w') as f:
        f.write('\n'.join(linux_logs) + '\n')
    
    logger.info(f"Created sample data in {output_path}")


if __name__ == "__main__":
    # For testing
    import tempfile
    import sys
    
    logging.basicConfig(level=logging.INFO)
    
    with tempfile.TemporaryDirectory() as temp_dir:
        # Create sample data
        create_sample_data(temp_dir)
        
        # Test ingestion
        db_path = Path(temp_dir) / "test.db"
        db = SIEMDatabase(str(db_path))
        
        ingestor = LogIngestor(db)
        results = ingestor.ingest_all(temp_dir, temp_dir)
        
        print(f"Ingestion results: {results}")
        
        # Show some stats
        stats = db.get_stats()
        print(f"Database stats: {stats}")
