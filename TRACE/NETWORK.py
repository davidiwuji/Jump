import os
from datetime import datetime

class TraceNETWORK:
    """Network-focused autonomous response"""
    
    def __init__(self, pol_engine, response_engine):
        self.pol = pol_engine
        self.response = response_engine
        
        # Network-specific detection
        self.lateral_movement_indicators = []
        self.data_exfiltration_sessions = []
        self.compromised_iot_devices = set()
    
    def detect_lateral_movement(self, connection):
        """
        Detect attacker moving between internal systems (Mitre T1021)
        """
        remote_ip = connection.get('remote_ip', '')
        remote_port = connection.get('remote_port', 0)
        
        # Internal-to-internal connection on unusual port
        if self._is_private_ip(remote_ip):
            # Sensitive ports for lateral movement
            if remote_port in [445, 3389, 22, 5985, 135, 139]:
                anomaly = self.pol.detect_behavioral_anomaly(connection)
                
                if anomaly['is_anomalous'] and anomaly['anomaly_score'] > 60:
                    return {
                        'detected': True,
                        'confidence': anomaly['anomaly_score'],
                        'technique': 'Lateral Movement',
                        'mitre_id': 'T1021',
                        'description': f"Unusual internal connection to {remote_ip}:{remote_port} via {connection.get('process')}",
                        'recommended_action': 'block_connection'
                    }
        
        return {'detected': False}
    
    def detect_data_exfiltration(self, connection):
        """
        Detect large data transfers to external IPs (Mitre T1041)
        """
        bytes_sent = connection.get('bytes_sent', 0)
        remote_ip = connection.get('remote_ip', '')
        
        # Check for unusual upload volume (> 5MB in a single connection check)
        if bytes_sent > 5 * 1024 * 1024: 
            if not self._is_private_ip(remote_ip):
                anomaly = self.pol.detect_behavioral_anomaly(connection)
                
                if anomaly['is_anomalous'] or bytes_sent > 50 * 1024 * 1024:
                    return {
                        'detected': True,
                        'confidence': min(100, anomaly['anomaly_score'] + 20 if anomaly['is_anomalous'] else 80),
                        'data_volume': f"{bytes_sent / (1024*1024):.2f} MB",
                        'technique': 'Data Exfiltration',
                        'mitre_id': 'T1041',
                        'recommended_action': 'throttle_bandwidth'
                    }
        
        return {'detected': False}
    
    def detect_port_scan(self, device_id, recent_connections):
        """
        Detect port scanning behavior (Mitre T1046)
        """
        unique_ports = set(c['remote_port'] for c in recent_connections if c['remote_ip'])
        if len(unique_ports) > 20:
            return {
                'detected': True,
                'confidence': 90,
                'technique': 'Network Service Discovery',
                'mitre_id': 'T1046',
                'port_count': len(unique_ports),
                'recommended_action': 'block_connection'
            }
        return {'detected': False}
    
    def detect_iot_compromise(self, device_fingerprint):
        """
        Detect compromised IoT devices (cameras, printers, smart devices)
        """
        # IoT devices should have very predictable behavior
        if device_fingerprint.get('device_type') in ['iot', 'camera', 'printer']:
            # Check for scanning behavior (IoT shouldn't scan)
            if device_fingerprint.get('port_scan_detected'):
                return {
                    'detected': True,
                    'confidence': 95,
                    'device': device_fingerprint['hostname'],
                    'technique': 'Compromised IoT Device',
                    'recommended_action': 'quarantine_device'
                }
        
        return {'detected': False}
    
    def _is_private_ip(self, ip):
        """Check if IP is internal"""
        if not ip: return True
        return ip.startswith('10.') or ip.startswith('192.168.') or ip.startswith('172.')
