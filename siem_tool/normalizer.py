"""
Log normalization for Windows and Linux systems.
"""

import json
import re
from datetime import datetime
from typing import Dict, List, Any, Optional
import logging

logger = logging.getLogger(__name__)


class LogNormalizer:
    """Base class for log normalization."""
    
    def normalize(self, raw_log: str) -> Optional[Dict[str, Any]]:
        """Normalize a raw log entry to common schema."""
        raise NotImplementedError


class WindowsEventLogNormalizer(LogNormalizer):
    """Normalizer for Windows Event Logs (JSON format)."""
    
    # Windows Event ID mappings
    EVENT_MAPPINGS = {
        4624: 'logon_success',
        4625: 'logon_failed', 
        4634: 'logoff',
        4648: 'logon_explicit',
        4688: 'process_start',
        4689: 'process_exit',
        4732: 'group_member_add',
        4733: 'group_member_remove',
        4740: 'account_locked',
        4767: 'account_unlocked',
        5140: 'network_share_access',
        1102: 'audit_log_cleared'
    }
    
    def normalize(self, raw_log: str) -> Optional[Dict[str, Any]]:
        """Normalize Windows Event Log JSON to common schema."""
        try:
            event = json.loads(raw_log)
            
            # Extract basic fields
            event_id = event.get('Event', {}).get('System', {}).get('EventID')
            if isinstance(event_id, dict):
                event_id = event_id.get('#text') or event_id.get('value')
            event_id = int(event_id) if event_id else None
            
            # Map event ID to action
            event_action = self.EVENT_MAPPINGS.get(event_id, f'event_id_{event_id}')
            
            # Extract timestamp
            timestamp = event.get('Event', {}).get('System', {}).get('TimeCreated', {}).get('@SystemTime')
            if timestamp:
                # Convert to ISO format
                timestamp = datetime.fromisoformat(timestamp.replace('Z', '+00:00')).isoformat()
            
            # Extract computer name
            host = event.get('Event', {}).get('System', {}).get('Computer')
            
            # Extract event data fields
            event_data = event.get('Event', {}).get('EventData', {})
            if isinstance(event_data, list):
                # Convert list format to dict
                data_dict = {}
                for item in event_data:
                    if isinstance(item, dict) and '@Name' in item:
                        data_dict[item['@Name']] = item.get('#text', '')
                event_data = data_dict
            
            # Extract user information
            user = None
            if event_id in [4624, 4625]:  # Logon events
                user = event_data.get('TargetUserName') or event_data.get('AccountName')
            elif event_id == 4688:  # Process creation
                user = event_data.get('SubjectUserName')
            
            # Extract process information
            process_name = None
            command_line = None
            if event_id == 4688:  # Process creation
                process_name = event_data.get('NewProcessName', '').split('\\')[-1]
                command_line = event_data.get('CommandLine')
            
            # Extract network information
            src_ip = event_data.get('IpAddress') or event_data.get('WorkstationName')
            
            # Determine status
            status = 'success'
            if event_id in [4625, 4740]:  # Failed logon, account locked
                status = 'failure'
            
            return {
                'ts': timestamp,
                'host': host,
                'os': 'windows',
                'user': user,
                'event_action': event_action,
                'process_name': process_name,
                'command_line': command_line,
                'src_ip': src_ip,
                'dest_ip': None,
                'status': status,
                'raw': event
            }
            
        except (json.JSONDecodeError, KeyError, TypeError) as e:
            logger.error(f"Failed to normalize Windows event log: {e}")
            return None


class LinuxLogNormalizer(LogNormalizer):
    """Normalizer for Linux system logs (auth.log, syslog)."""
    
    # Regex patterns for common Linux log formats
    SYSLOG_PATTERN = re.compile(
        r'(?P<timestamp>\w+\s+\d+\s+\d+:\d+:\d+)\s+'
        r'(?P<host>\S+)\s+'
        r'(?P<program>[^:\[\s]+)(?:\[(?P<pid>\d+)\])?:\s*'
        r'(?P<message>.*)'
    )
    
    # SSH authentication patterns
    SSH_PATTERNS = {
        'ssh_success': re.compile(r'Accepted \w+ for (?P<user>\w+) from (?P<src_ip>[\d.]+)'),
        'ssh_failed': re.compile(r'Failed password for (?P<user>\w+) from (?P<src_ip>[\d.]+)'),
        'ssh_invalid_user': re.compile(r'Invalid user (?P<user>\w+) from (?P<src_ip>[\d.]+)'),
        'ssh_disconnect': re.compile(r'Disconnected from (?P<src_ip>[\d.]+)'),
    }
    
    # Sudo patterns
    SUDO_PATTERNS = {
        'sudo_success': re.compile(r'(?P<user>\w+) : TTY=\S+ ; PWD=\S+ ; USER=(?P<target_user>\w+) ; COMMAND=(?P<command>.*)'),
        'sudo_failed': re.compile(r'(?P<user>\w+) : (?P<attempts>\d+) incorrect password attempts?'),
    }
    
    # Service patterns
    SERVICE_PATTERNS = {
        'service_start': re.compile(r'Started (?P<service>.*)'),
        'service_stop': re.compile(r'Stopped (?P<service>.*)'),
        'service_failed': re.compile(r'Failed to start (?P<service>.*)'),
    }
    
    def normalize(self, raw_log: str) -> Optional[Dict[str, Any]]:
        """Normalize Linux syslog entry to common schema."""
        try:
            # Parse basic syslog format
            match = self.SYSLOG_PATTERN.match(raw_log.strip())
            if not match:
                return None
            
            groups = match.groupdict()
            timestamp_str = groups['timestamp']
            host = groups['host']
            program = groups['program']
            message = groups['message']
            
            # Convert timestamp to ISO format (assuming current year)
            current_year = datetime.now().year
            timestamp = datetime.strptime(f"{current_year} {timestamp_str}", "%Y %b %d %H:%M:%S")
            
            # Initialize normalized event
            normalized = {
                'ts': timestamp.isoformat(),
                'host': host,
                'os': 'linux',
                'user': None,
                'event_action': 'system_log',
                'process_name': program,
                'command_line': None,
                'src_ip': None,
                'dest_ip': None,
                'status': 'success',
                'raw': {'original': raw_log}
            }
            
            # Parse specific log types
            if program in ['sshd', 'ssh']:
                normalized.update(self._parse_ssh_log(message))
            elif program == 'sudo':
                normalized.update(self._parse_sudo_log(message))
            elif program == 'systemd':
                normalized.update(self._parse_systemd_log(message))
            elif 'auditd' in program:
                normalized.update(self._parse_auditd_log(message))
            
            return normalized
            
        except Exception as e:
            logger.error(f"Failed to normalize Linux log: {e}")
            return None
    
    def _parse_ssh_log(self, message: str) -> Dict[str, Any]:
        """Parse SSH-specific log messages."""
        updates = {}
        
        for action, pattern in self.SSH_PATTERNS.items():
            match = pattern.search(message)
            if match:
                groups = match.groupdict()
                updates['user'] = groups.get('user')
                updates['src_ip'] = groups.get('src_ip')
                
                if action == 'ssh_success':
                    updates['event_action'] = 'logon_success'
                    updates['status'] = 'success'
                elif action in ['ssh_failed', 'ssh_invalid_user']:
                    updates['event_action'] = 'logon_failed'
                    updates['status'] = 'failure'
                elif action == 'ssh_disconnect':
                    updates['event_action'] = 'logoff'
                    updates['status'] = 'success'
                break
        
        return updates
    
    def _parse_sudo_log(self, message: str) -> Dict[str, Any]:
        """Parse sudo-specific log messages."""
        updates = {}
        
        for action, pattern in self.SUDO_PATTERNS.items():
            match = pattern.search(message)
            if match:
                groups = match.groupdict()
                updates['user'] = groups.get('user')
                
                if action == 'sudo_success':
                    updates['event_action'] = 'privilege_escalation'
                    updates['command_line'] = groups.get('command')
                    updates['status'] = 'success'
                elif action == 'sudo_failed':
                    updates['event_action'] = 'privilege_escalation_failed'
                    updates['status'] = 'failure'
                break
        
        return updates
    
    def _parse_systemd_log(self, message: str) -> Dict[str, Any]:
        """Parse systemd service messages."""
        updates = {}
        
        for action, pattern in self.SERVICE_PATTERNS.items():
            match = pattern.search(message)
            if match:
                service = match.group('service')
                updates['event_action'] = action
                updates['raw'] = {'service': service}
                
                # Check for security-related services
                if any(sec_service in service.lower() for sec_service in 
                       ['auditd', 'rsyslog', 'firewall', 'antivirus', 'defender']):
                    updates['event_action'] = 'security_service_' + action.split('_')[1]
                
                if action == 'service_failed':
                    updates['status'] = 'failure'
                break
        
        return updates
    
    def _parse_auditd_log(self, message: str) -> Dict[str, Any]:
        """Parse auditd log messages."""
        updates = {'event_action': 'audit_event'}
        
        # Check for auditd service status
        if 'stopped' in message.lower():
            updates['event_action'] = 'security_service_stopped'
            updates['status'] = 'failure'
        elif 'started' in message.lower():
            updates['event_action'] = 'security_service_started'
        
        return updates


class LogNormalizerFactory:
    """Factory for creating appropriate log normalizers."""
    
    @staticmethod
    def create_normalizer(log_type: str) -> LogNormalizer:
        """Create normalizer based on log type."""
        if log_type.lower() in ['windows', 'evtx', 'json']:
            return WindowsEventLogNormalizer()
        elif log_type.lower() in ['linux', 'syslog', 'auth']:
            return LinuxLogNormalizer()
        else:
            raise ValueError(f"Unsupported log type: {log_type}")
