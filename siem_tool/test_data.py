"""
Generate test data for SIEM tool validation.
"""

import json
import random
from datetime import datetime, timedelta
from pathlib import Path
from typing import List, Dict, Any
import logging

logger = logging.getLogger(__name__)


class TestDataGenerator:
    """Generate realistic test data for SIEM validation."""
    
    def __init__(self):
        self.start_time = datetime.now() - timedelta(hours=24)
        self.hosts = ['WORKSTATION01', 'WORKSTATION02', 'SERVER01', 'DC01', 'WEB01']
        self.linux_hosts = ['server01', 'web01', 'db01', 'app01', 'gateway01']
        self.users = ['admin', 'user01', 'user02', 'svc_account', 'backup_user', 'jane.doe', 'john.smith']
        self.attacker_ips = ['192.168.1.100', '10.0.0.50', '172.16.1.200']
        self.legitimate_ips = ['192.168.1.10', '192.168.1.20', '10.0.0.100']
    
    def generate_windows_events(self, output_file: str, num_events: int = 200):
        """Generate realistic Windows security events."""
        events = []
        
        # Generate normal events
        for i in range(int(num_events * 0.8)):  # 80% normal events
            event_time = self.start_time + timedelta(minutes=random.randint(0, 1440))
            
            event_types = [
                self._create_successful_logon,
                self._create_process_start,
                self._create_logoff,
                self._create_network_access
            ]
            
            event_func = random.choice(event_types)
            if event_func in [self._create_network_access, self._create_logoff]:
                event = event_func(event_time)
            else:
                event = event_func(event_time, False)
            events.append(event)
        
        # Generate suspicious events for rule testing
        
        # R1: Brute force attack
        brute_force_time = self.start_time + timedelta(hours=10)
        for i in range(15):  # 15 failed attempts in 5 minutes
            event = self._create_failed_logon(
                brute_force_time + timedelta(seconds=i*20),
                user='admin',
                src_ip='192.168.1.100',
                host='WORKSTATION01'
            )
            events.append(event)
        
        # R3: Suspicious PowerShell process
        suspicious_time = self.start_time + timedelta(hours=12)
        event = self._create_suspicious_process(suspicious_time)
        events.append(event)
        
        # R4: New local admin added
        admin_time = self.start_time + timedelta(hours=14)
        event = self._create_group_member_add(admin_time)
        events.append(event)
        
        # Add some more random failed logons
        for i in range(int(num_events * 0.1)):  # 10% failed logons
            event_time = self.start_time + timedelta(minutes=random.randint(0, 1440))
            event = self._create_failed_logon(event_time)
            events.append(event)
        
        # Sort by time
        events.sort(key=lambda x: x['Event']['System']['TimeCreated']['@SystemTime'])
        
        # Write to file
        with open(output_file, 'w') as f:
            json.dump(events, f, indent=2)
        
        logger.info(f"Generated {len(events)} Windows events in {output_file}")
        return len(events)
    
    def generate_linux_logs(self, output_file: str, num_events: int = 200):
        """Generate realistic Linux syslog entries."""
        logs = []
        
        # Generate normal events
        for i in range(int(num_events * 0.8)):  # 80% normal events
            event_time = self.start_time + timedelta(minutes=random.randint(0, 1440))
            
            log_types = [
                self._create_ssh_success,
                self._create_sudo_success,
                self._create_system_message,
                self._create_ssh_disconnect
            ]
            
            log = random.choice(log_types)(event_time)
            logs.append(log)
        
        # Generate suspicious events for rule testing
        
        # R1: Brute force attack (Linux)
        brute_force_time = self.start_time + timedelta(hours=8)
        for i in range(12):  # 12 failed SSH attempts
            log = self._create_ssh_failed(
                brute_force_time + timedelta(seconds=i*30),
                user='root',
                src_ip='192.168.1.100',
                host='server01'
            )
            logs.append(log)
        
        # R2: Privilege escalation pattern
        priv_esc_time = self.start_time + timedelta(hours=16)
        # First some failed sudo attempts
        for i in range(6):
            log = self._create_sudo_failed(
                priv_esc_time + timedelta(seconds=i*10),
                user='user01',
                host='server01'
            )
            logs.append(log)
        
        # Then a successful sudo
        log = self._create_sudo_success(
            priv_esc_time + timedelta(minutes=2),
            user='user01',
            command='/bin/cat /etc/shadow',
            host='server01'
        )
        logs.append(log)
        
        # R5: Lateral movement - same user failing on multiple hosts
        lateral_time = self.start_time + timedelta(hours=18)
        for i, host in enumerate(['server01', 'web01', 'db01']):
            for j in range(2):  # 2 failures per host
                log = self._create_ssh_failed(
                    lateral_time + timedelta(minutes=i*5 + j),
                    user='admin',
                    src_ip='10.0.0.50',
                    host=host
                )
                logs.append(log)
        
        # R6: Security service stopped
        service_time = self.start_time + timedelta(hours=20)
        log = self._create_service_stopped(service_time, 'auditd', 'server01')
        logs.append(log)
        
        # Add some random failed attempts
        for i in range(int(num_events * 0.1)):  # 10% failed attempts
            event_time = self.start_time + timedelta(minutes=random.randint(0, 1440))
            log = self._create_ssh_failed(event_time)
            logs.append(log)
        
        # Sort by time and convert to strings
        log_entries = []
        for log_data in sorted(logs, key=lambda x: x['timestamp']):
            log_entry = self._format_linux_log(log_data)
            log_entries.append(log_entry)
        
        # Write to file
        with open(output_file, 'w') as f:
            f.write('\n'.join(log_entries) + '\n')
        
        logger.info(f"Generated {len(log_entries)} Linux log entries in {output_file}")
        return len(log_entries)
    
    def _create_successful_logon(self, timestamp: datetime, suspicious: bool = False):
        """Create Windows successful logon event (4624)."""
        return {
            "Event": {
                "System": {
                    "EventID": 4624,
                    "TimeCreated": {"@SystemTime": timestamp.isoformat() + "Z"},
                    "Computer": random.choice(self.hosts)
                },
                "EventData": {
                    "TargetUserName": random.choice(self.users),
                    "IpAddress": random.choice(self.legitimate_ips),
                    "WorkstationName": "CLIENT-PC"
                }
            }
        }
    
    def _create_failed_logon(self, timestamp: datetime, user: str = None, src_ip: str = None, host: str = None):
        """Create Windows failed logon event (4625)."""
        return {
            "Event": {
                "System": {
                    "EventID": 4625,
                    "TimeCreated": {"@SystemTime": timestamp.isoformat() + "Z"},
                    "Computer": host or random.choice(self.hosts)
                },
                "EventData": {
                    "TargetUserName": user or random.choice(self.users),
                    "IpAddress": src_ip or random.choice(self.attacker_ips),
                    "WorkstationName": "ATTACKER-PC"
                }
            }
        }
    
    def _create_process_start(self, timestamp: datetime, suspicious: bool = False):
        """Create Windows process creation event (4688)."""
        if suspicious:
            process_name = "C:\\Windows\\System32\\powershell.exe"
            command_line = "powershell.exe -EncodedCommand UABvAHcAZQByAFMAaABlAGwAbAA="
        else:
            processes = [
                ("C:\\Windows\\System32\\notepad.exe", "notepad.exe document.txt"),
                ("C:\\Program Files\\Microsoft Office\\WINWORD.EXE", "WINWORD.EXE /n"),
                ("C:\\Windows\\explorer.exe", "explorer.exe"),
                ("C:\\Windows\\System32\\svchost.exe", "svchost.exe -k netsvcs")
            ]
            process_name, command_line = random.choice(processes)
        
        return {
            "Event": {
                "System": {
                    "EventID": 4688,
                    "TimeCreated": {"@SystemTime": timestamp.isoformat() + "Z"},
                    "Computer": random.choice(self.hosts)
                },
                "EventData": {
                    "SubjectUserName": random.choice(self.users),
                    "NewProcessName": process_name,
                    "CommandLine": command_line
                }
            }
        }
    
    def _create_suspicious_process(self, timestamp: datetime):
        """Create suspicious process for R3 rule."""
        return {
            "Event": {
                "System": {
                    "EventID": 4688,
                    "TimeCreated": {"@SystemTime": timestamp.isoformat() + "Z"},
                    "Computer": "WORKSTATION02"
                },
                "EventData": {
                    "SubjectUserName": "user02",
                    "NewProcessName": "C:\\Windows\\System32\\powershell.exe",
                    "CommandLine": "powershell.exe -WindowStyle Hidden -EncodedCommand SQBuAHYAbwBrAGUALQBXAGUAYgBSAGUAcQB1AGUAcwB0"
                }
            }
        }
    
    def _create_group_member_add(self, timestamp: datetime):
        """Create group member addition event (4732)."""
        return {
            "Event": {
                "System": {
                    "EventID": 4732,
                    "TimeCreated": {"@SystemTime": timestamp.isoformat() + "Z"},
                    "Computer": "DC01"
                },
                "EventData": {
                    "TargetUserName": "suspicious_user",
                    "GroupName": "Administrators",
                    "SubjectUserName": "domain_admin"
                }
            }
        }
    
    def _create_logoff(self, timestamp: datetime):
        """Create logoff event (4634)."""
        return {
            "Event": {
                "System": {
                    "EventID": 4634,
                    "TimeCreated": {"@SystemTime": timestamp.isoformat() + "Z"},
                    "Computer": random.choice(self.hosts)
                },
                "EventData": {
                    "TargetUserName": random.choice(self.users)
                }
            }
        }
    
    def _create_network_access(self, timestamp: datetime):
        """Create network share access event (5140)."""
        return {
            "Event": {
                "System": {
                    "EventID": 5140,
                    "TimeCreated": {"@SystemTime": timestamp.isoformat() + "Z"},
                    "Computer": "SERVER01"
                },
                "EventData": {
                    "SubjectUserName": random.choice(self.users),
                    "ShareName": "\\\\*\\SYSVOL",
                    "IpAddress": random.choice(self.legitimate_ips)
                }
            }
        }
    
    def _create_ssh_success(self, timestamp: datetime, user: str = None, src_ip: str = None, host: str = None):
        """Create SSH successful login log."""
        return {
            "timestamp": timestamp,
            "host": host or random.choice(self.linux_hosts),
            "program": "sshd",
            "pid": random.randint(1000, 9999),
            "user": user or random.choice(self.users),
            "src_ip": src_ip or random.choice(self.legitimate_ips),
            "message_type": "ssh_success"
        }
    
    def _create_ssh_failed(self, timestamp: datetime, user: str = None, src_ip: str = None, host: str = None):
        """Create SSH failed login log."""
        return {
            "timestamp": timestamp,
            "host": host or random.choice(self.linux_hosts),
            "program": "sshd",
            "pid": random.randint(1000, 9999),
            "user": user or random.choice(self.users),
            "src_ip": src_ip or random.choice(self.attacker_ips),
            "message_type": "ssh_failed"
        }
    
    def _create_ssh_disconnect(self, timestamp: datetime, src_ip: str = None, host: str = None):
        """Create SSH disconnect log."""
        return {
            "timestamp": timestamp,
            "host": host or random.choice(self.linux_hosts),
            "program": "sshd",
            "pid": random.randint(1000, 9999),
            "src_ip": src_ip or random.choice(self.legitimate_ips),
            "message_type": "ssh_disconnect"
        }
    
    def _create_sudo_success(self, timestamp: datetime, user: str = None, command: str = None, host: str = None):
        """Create successful sudo log."""
        return {
            "timestamp": timestamp,
            "host": host or random.choice(self.linux_hosts),
            "program": "sudo",
            "user": user or random.choice(self.users),
            "target_user": "root",
            "command": command or "/usr/bin/whoami",
            "message_type": "sudo_success"
        }
    
    def _create_sudo_failed(self, timestamp: datetime, user: str = None, host: str = None):
        """Create failed sudo log."""
        return {
            "timestamp": timestamp,
            "host": host or random.choice(self.linux_hosts),
            "program": "sudo",
            "user": user or random.choice(self.users),
            "attempts": random.randint(1, 3),
            "message_type": "sudo_failed"
        }
    
    def _create_service_stopped(self, timestamp: datetime, service: str, host: str = None):
        """Create service stopped log."""
        return {
            "timestamp": timestamp,
            "host": host or random.choice(self.linux_hosts),
            "program": "systemd",
            "service": service,
            "message_type": "service_stopped"
        }
    
    def _create_system_message(self, timestamp: datetime, host: str = None):
        """Create generic system message."""
        messages = [
            "User logged in successfully",
            "Network interface up",
            "Backup completed successfully",
            "System update installed"
        ]
        
        return {
            "timestamp": timestamp,
            "host": host or random.choice(self.linux_hosts),
            "program": random.choice(["systemd", "kernel", "NetworkManager"]),
            "message": random.choice(messages),
            "message_type": "system_message"
        }
    
    def _format_linux_log(self, log_data: Dict[str, Any]) -> str:
        """Format log data into syslog format."""
        timestamp = log_data["timestamp"].strftime("%b %d %H:%M:%S")
        host = log_data["host"]
        program = log_data["program"]
        pid = log_data.get("pid", "")
        
        if log_data["message_type"] == "ssh_success":
            message = f"Accepted password for {log_data['user']} from {log_data['src_ip']} port 22 ssh2"
        elif log_data["message_type"] == "ssh_failed":
            message = f"Failed password for {log_data['user']} from {log_data['src_ip']} port 22 ssh2"
        elif log_data["message_type"] == "ssh_disconnect":
            message = f"Disconnected from {log_data['src_ip']} port 22"
        elif log_data["message_type"] == "sudo_success":
            message = f"{log_data['user']} : TTY=pts/0 ; PWD=/home/{log_data['user']} ; USER={log_data['target_user']} ; COMMAND={log_data['command']}"
        elif log_data["message_type"] == "sudo_failed":
            message = f"{log_data['user']} : {log_data['attempts']} incorrect password attempts"
        elif log_data["message_type"] == "service_stopped":
            message = f"Stopped {log_data['service']}"
        else:
            message = log_data.get("message", "System message")
        
        if pid:
            return f"{timestamp} {host} {program}[{pid}]: {message}"
        else:
            return f"{timestamp} {host} {program}: {message}"


def generate_comprehensive_test_data(base_dir: str = '.'):
    """Generate comprehensive test data for all components."""
    base_path = Path(base_dir)
    
    # Ensure input directories exist
    windows_dir = base_path / 'input' / 'windows'
    linux_dir = base_path / 'input' / 'linux'
    
    windows_dir.mkdir(parents=True, exist_ok=True)
    linux_dir.mkdir(parents=True, exist_ok=True)
    
    generator = TestDataGenerator()
    
    print("Generating comprehensive test data...")
    
    # Generate Windows events
    windows_file = windows_dir / 'security_events.json'
    windows_count = generator.generate_windows_events(str(windows_file), 300)
    
    # Generate Linux logs
    linux_file = linux_dir / 'auth.log'
    linux_count = generator.generate_linux_logs(str(linux_file), 250)
    
    print("Test data generation complete")
    print(f"Generated {windows_count} Windows events and {linux_count} Linux logs")
    
    return windows_count + linux_count


if __name__ == "__main__":
    import sys
    base_dir = sys.argv[1] if len(sys.argv) > 1 else '.'
    generate_comprehensive_test_data(base_dir)
