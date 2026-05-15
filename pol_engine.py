"""
Jump - Pattern-of-Life Learning Engine
Self-learning behavioral baseline without signatures or rules
"""

import numpy as np
from collections import defaultdict, deque
from datetime import datetime, timedelta
import json
from scipy import stats

class PatternOfLifeEngine:
    """
    Learns normal behavior patterns for users, devices, and network assets
    No predefined rules — purely data-driven
    """
    
    def __init__(self):
        # Per-device profiles
        self.device_profiles = defaultdict(lambda: {
            'connections': deque(maxlen=1000),
            'processes': deque(maxlen=500),
            'bandwidth_patterns': deque(maxlen=288),  # 24h at 5-min intervals
            'temporal_patterns': self._init_temporal_profile(),
            'entropy_history': deque(maxlen=100),
            'first_seen': datetime.now(),
            'last_updated': datetime.now(),
            'confidence': 0.0  # 0-100
        })
        
        # Per-process profiles
        self.process_profiles = defaultdict(lambda: {
            'typical_ports': set(),
            'typical_ips': set(),
            'connection_frequency': [],
            'data_volume_patterns': [],
            'time_of_day_pattern': [0] * 24,
            'confidence': 0.0
        })
        
        # Global network patterns
        self.network_baseline = {
            'hourly_connection_counts': [0] * 24,
            'hourly_bandwidth': [0] * 24,
            'port_frequency': defaultdict(int),
            'protocol_distribution': defaultdict(int)
        }
        
        # Ransomware-specific indicators
        self.ransomware_indicators = {
            'rapid_file_encryption_pattern': False,
            'unusual_file_extension_changes': False,
            'mass_file_access_spike': False,
            'crypto_library_loading': False
        }
    
    def _init_temporal_profile(self):
        """Initialize time-based pattern arrays"""
        return {
            'hourly': [0] * 24,      # Activity by hour
            'daily': [0] * 7,        # Activity by day of week
            'connection_bursts': [],  # Timestamps of burst activity
            'quiet_periods': []       # Times of minimal activity
        }
    
    def ingest_connection(self, connection_data):
        """
        Learn from a new connection
        connection_data: {device_id, process, remote_ip, remote_port, bytes_sent, bytes_recv, timestamp}
        """
        device_id = connection_data['device_id']
        profile = self.device_profiles[device_id]
        
        # Update connection history
        profile['connections'].append({
            'timestamp': connection_data['timestamp'],
            'remote_ip': connection_data['remote_ip'],
            'remote_port': connection_data['remote_port'],
            'process': connection_data['process'],
            'bytes_sent': connection_data['bytes_sent'],
            'bytes_recv': connection_data['bytes_recv']
        })
        
        # Update process profile
        process_name = connection_data['process']
        proc_profile = self.process_profiles[process_name]
        proc_profile['typical_ports'].add(connection_data['remote_port'])
        proc_profile['typical_ips'].add(connection_data['remote_ip'])
        
        # Update temporal patterns
        hour = connection_data['timestamp'].hour
        day = connection_data['timestamp'].weekday()
        profile['temporal_patterns']['hourly'][hour] += 1
        profile['temporal_patterns']['daily'][day] += 1
        
        # Update bandwidth patterns
        total_bytes = connection_data['bytes_sent'] + connection_data['bytes_recv']
        profile['bandwidth_patterns'].append({
            'timestamp': connection_data['timestamp'],
            'bytes': total_bytes
        })
        
        # Update confidence (grows with samples)
        sample_count = len(profile['connections'])
        profile['confidence'] = min(100, (sample_count / 200) * 100)
        profile['last_updated'] = datetime.now()
    
    def calculate_entropy(self, data_sequence):
        """
        Calculate Shannon entropy of a sequence
        High entropy = random/chaotic behavior (potential malware)
        """
        if not data_sequence:
            return 0
        
        unique, counts = np.unique(data_sequence, return_counts=True)
        probabilities = counts / len(data_sequence)
        entropy = -np.sum(probabilities * np.log2(probabilities + 1e-10))
        
        return entropy
    
    def detect_behavioral_anomaly(self, connection_data):
        """
        Determine if this connection deviates from learned pattern-of-life
        Returns: {is_anomalous: bool, anomaly_score: 0-100, reasons: []}
        """
        device_id = connection_data['device_id']
        profile = self.device_profiles[device_id]
        
        # Not enough data to judge yet
        if profile['confidence'] < 30:
            return {
                'is_anomalous': False,
                'anomaly_score': 0,
                'reasons': ['Insufficient learning data'],
                'confidence': profile['confidence']
            }
        
        anomalies = []
        anomaly_score = 0
        
        # 1. Temporal anomaly (wrong time of day/week)
        current_hour = connection_data['timestamp'].hour
        expected_activity = profile['temporal_patterns']['hourly'][current_hour]
        
        if expected_activity < 2 and len(profile['connections']) > 100:
            anomalies.append(f"Connection at unusual hour ({current_hour}:00)")
            anomaly_score += 15
        
        # 2. New process behavior
        process = connection_data['process']
        proc_profile = self.process_profiles[process]
        
        if connection_data['remote_port'] not in proc_profile['typical_ports']:
            if len(proc_profile['typical_ports']) > 5:  # Only if we know this process well
                anomalies.append(f"{process} using new port {connection_data['remote_port']}")
                anomaly_score += 20
        
        # 3. Bandwidth anomaly
        recent_bandwidth = [b['bytes'] for b in list(profile['bandwidth_patterns'])[-20:]]
        if recent_bandwidth:
            mean_bw = np.mean(recent_bandwidth)
            std_bw = np.std(recent_bandwidth) or 1
            current_bw = connection_data['bytes_sent'] + connection_data['bytes_recv']
            
            z_score = abs((current_bw - mean_bw) / std_bw)
            
            if z_score > 3.0:
                anomalies.append(f"Unusual data volume (Z={z_score:.1f}σ)")
                anomaly_score += min(30, int(z_score * 5))
        
        # 4. Entropy analysis (randomness)
        recent_ports = [c['remote_port'] for c in list(profile['connections'])[-50:]]
        port_entropy = self.calculate_entropy(recent_ports)
        
        if port_entropy > 4.5:  # High randomness = potential port scanning
            anomalies.append(f"High port entropy ({port_entropy:.2f}) - possible scanning")
            anomaly_score += 25
        
        # 5. Rare destination
        remote_ip = connection_data['remote_ip']
        ip_frequency = sum(1 for c in profile['connections'] if c['remote_ip'] == remote_ip)
        
        if ip_frequency == 0 and len(profile['connections']) > 100:
            anomalies.append(f"First-time connection to {remote_ip}")
            anomaly_score += 10
        
        return {
            'is_anomalous': anomaly_score > 30,
            'anomaly_score': min(100, anomaly_score),
            'reasons': anomalies,
            'explanation': self.get_anomaly_explanation(anomalies, anomaly_score),
            'confidence': profile['confidence']
        }
    
    def get_anomaly_explanation(self, reasons, score):
        """
        Generates a hint for LLMs to create a natural language summary
        """
        if not reasons:
            return "Normal behavior detected."
        
        severity = "Critical" if score > 85 else "High" if score > 70 else "Medium"
        explanation = f"Behavioral baseline deviation ({severity} Risk). "
        explanation += "Detected indicators: " + "; ".join(reasons) + "."
        return explanation
    
    def detect_ransomware_behavior(self, file_access_data):
        """
        Detect ransomware-specific behavioral patterns
        file_access_data: {process, files_accessed: [], encryption_detected: bool}
        """
        indicators = []
        confidence = 0
        
        # Pattern 1: Rapid file encryption (many files in short time)
        files_accessed = file_access_data.get('files_accessed', [])
        time_window = 60  # seconds
        
        if len(files_accessed) > 50:  # 50+ files in last minute
            indicators.append("Mass file access spike detected")
            confidence += 35
        
        # Pattern 2: File extension changes (.pdf → .encrypted)
        extension_changes = file_access_data.get('extension_changes', [])
        if len(extension_changes) > 10:
            indicators.append(f"Unusual file renaming: {len(extension_changes)} files")
            confidence += 30
        
        # Pattern 3: Crypto library loading
        if file_access_data.get('crypto_library_loaded'):
            indicators.append("Cryptographic library loaded by unusual process")
            confidence += 20
        
        # Pattern 4: Ransom note creation
        ransom_keywords = ['readme', 'decrypt', 'bitcoin', 'ransom', 'payment']
        files_created = file_access_data.get('files_created', [])
        
        for filename in files_created:
            if any(keyword in filename.lower() for keyword in ransom_keywords):
                indicators.append(f"Ransom note detected: {filename}")
                confidence += 40
                break
        
        return {
            'is_ransomware': confidence > 50,
            'confidence': min(100, confidence),
            'indicators': indicators,
            'recommended_action': 'IMMEDIATE_QUARANTINE' if confidence > 70 else 'INVESTIGATE'
        }
    
    def export_profile(self, device_id):
        """Export learned profile for persistence"""
        profile = self.device_profiles[device_id]
        
        return {
            'device_id': device_id,
            'confidence': profile['confidence'],
            'first_seen': profile['first_seen'].isoformat(),
            'last_updated': profile['last_updated'].isoformat(),
            'connection_count': len(profile['connections']),
            'temporal_patterns': profile['temporal_patterns'],
            'typical_processes': list(self.process_profiles.keys())
        }
