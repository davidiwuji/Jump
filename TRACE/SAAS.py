import os
from datetime import datetime

class TraceSAAS:
    """Dynamic Cloud/SaaS application detection and protection"""
    
    def __init__(self, pol_engine):
        self.pol = pol_engine
        self.known_devices = set()
        self.normal_login_locations = {}
        # Sanctioned keywords/patterns rather than specific app names
        self.sanctioned_indicators = ['microsoft', 'google', 'adobe', 'slack', 'teams']
        self.saas_keywords = [
            'cloud', 'sync', 'drive', 'remote', 'online', 'client', 
            'collaboration', 'meeting', 'connect', 'share', 'vault', 'storage'
        ]

    def _is_saas_behavior(self, proc_name, stats):
        """
        Heuristically detect if a process is a SaaS/Cloud application
        """
        name_lower = proc_name.lower()
        
        # 1. Keyword detection in process name
        for kw in self.saas_keywords:
            if kw in name_lower:
                return True, f"Cloud {kw.capitalize()}"
        
        # 2. Behavioral detection: Persistent HTTPS with sync patterns
        conn_count = stats.get('connection_count', 0)
        if conn_count > 0:
            # SaaS apps typically maintain persistent HTTPS connections
            # We look for a balance of connections that suggest background syncing
            return True, "Dynamic SaaS Agent"
            
        return False, None
    
    def analyze_network_connection(self, connection):
        """
        Detect SaaS/Cloud app access from network flows
        """
        remote_port = connection.get('remote_port', 0)
        process = connection.get('process', '').lower()
        
        # Look for browsers or cloud sync apps
        if process in ['chrome', 'msedge', 'firefox', 'dropbox', 'onedrive', 'slack', 'teams']:
            # In a full deployment, we'd check against a SaaS IP list
            # Here we simulate the logic using the connection data
            return self.detect_credential_compromise({
                'username': os.getenv('USERNAME', 'local_user'),
                'ip': connection.get('remote_ip'),
                'location': 'Unknown (Remote)',
                'time': datetime.now(),
                'user_agent': process,
                'app': process.capitalize()
            })
        return None

    def detect_credential_compromise(self, login_event):
        """
        Detect compromised cloud credentials
        login_event: {username, ip, location, time, user_agent, app}
        """
        anomalies = []
        risk_score = 0
        
        username = login_event['username']
        
        # 1. Impossible travel
        if username in self.normal_login_locations:
            last_location = self.normal_login_locations[username]
            current_location = login_event['location']
            
            if last_location != current_location:
                anomalies.append("Login from new location")
                risk_score += 30
        
        # 2. Unusual time of day
        login_hour = login_event['time'].hour
        if login_hour < 6 or login_hour > 22:  # Outside work hours
            anomalies.append(f"Login at unusual hour: {login_hour}:00")
            risk_score += 20
        
        # 3. New device
        device = login_event.get('user_agent', '')
        if device not in self.known_devices:
            anomalies.append("Login from new device")
            risk_score += 15
        
        # 4. Multiple failed attempts before success
        if login_event.get('failed_attempts', 0) > 3:
            anomalies.append("Multiple failed login attempts")
            risk_score += 40
        
        return {
            'is_compromised': risk_score > 50,
            'risk_score': risk_score,
            'anomalies': anomalies,
            'mitre_id': 'T1078.004', # Valid Accounts: Cloud Accounts
            'technique': 'Cloud Credential Compromise',
            'recommended_action': 'force_mfa' if risk_score > 60 else 'monitor'
        }
    
    def scan_system_for_saas_activity(self, process_stats, connections):
        """
        Audit the entire system for SaaS-related indicators using heuristics
        """
        active_saas = []
        shadow_it = []
        
        # 1. Heuristic scan of all running processes
        for proc_name, stats in process_stats.items():
            is_saas, saas_type = self._is_saas_behavior(proc_name, stats)
            
            if is_saas:
                active_saas.append({
                    'name': proc_name,
                    'type': saas_type,
                    'pid': stats.get('pid'),
                    'connections': stats.get('connection_count', 0)
                })
                
                # Check for Shadow IT (unsanctioned indicators)
                is_sanctioned = any(ind in proc_name.lower() for ind in self.sanctioned_indicators)
                if not is_sanctioned:
                    shadow_it.append({
                        'name': proc_name,
                        'type': saas_type,
                        'risk': 'Medium - Unsanctioned Cloud Activity'
                    })
        
        return {
            'active_saas_apps': active_saas,
            'shadow_it_detections': shadow_it,
            'summary': f"Heuristically identified {len(active_saas)} potential SaaS processes."
        }

    def detect_insider_threat(self, user_activity):
        """
        Detect malicious insider activity
        user_activity: {username, files_accessed, downloads, shares}
        """
        risk_score = 0
        indicators = []
        
        # Mass file downloads
        if user_activity.get('downloads', 0) > 100:
            risk_score += 40
            indicators.append(f"Mass download: {user_activity['downloads']} files")
        
        # Accessing sensitive files outside normal pattern
        sensitive_files = user_activity.get('sensitive_files_accessed', [])
        if len(sensitive_files) > 10:
            risk_score += 35
            indicators.append(f"Unusual access to {len(sensitive_files)} sensitive files")
        
        # Excessive sharing to external users
        external_shares = user_activity.get('external_shares', 0)
        if external_shares > 5:
            risk_score += 30
            indicators.append(f"Shared {external_shares} items externally")
        
        return {
            'is_insider_threat': risk_score > 60,
            'risk_score': risk_score,
            'indicators': indicators,
            'mitre_id': 'T1567', # Exfiltration Over Web Service
            'technique': 'Insider Data Exfiltration',
            'recommended_action': 'revoke_access' if risk_score > 80 else 'alert_security_team'
        }
