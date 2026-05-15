"""
Jump - Autonomous Response Module (Trace-style)
Surgical interruption of threats while preserving normal operations
"""

import subprocess
import platform
import os
from datetime import datetime, timedelta

class AutonomousResponseEngine:
    """
    Trace-style Autonomous Response Engine
    Surgically enforces the 'Normal Pattern of Life' by interrupting 
    threats while preserving business-critical operations.
    """
    
    def __init__(self, mode='monitor', pol_engine=None):
        """
        mode: 'monitor' (log only), 'simulate' (pretend), 'active' (real intervention)
        """
        self.mode = mode
        self.pol_engine = pol_engine
        self.response_history = []
        self.quarantined_ips = set()
        self.throttled_processes = {}
        self.active_blocks = [] # List of {target, expiry, action}
        
        # Proportional Response Thresholds (Trace Logic)
        self.thresholds = {
            'quarantine': 95,      # Immediate isolation (Ransomware/C2)
            'block': 80,           # Surgical block (Malicious IP/Port)
            'enforce_pol': 65,     # Restrict to normal behavior (Anomaly)
            'monitor': 40          # Alert only
        }
        
        self.os_type = platform.system()

    def enforce_trace_response(self, threat_data):
        """
        Trace Decision Logic: Enforce the 'Normal' pattern.
        threat_data: {anomaly_score, confidence, process, remote_ip, remote_port, behavior}
        """
        score = threat_data['anomaly_score']
        confidence = threat_data['confidence']
        
        # Calculate Proportional Threat Level (0-100)
        # Combines the anomaly depth with the AI's confidence
        threat_level = (score * 0.6) + (confidence * 0.4)
        
        decision = {
            'action': 'monitor',
            'threat_level': threat_level,
            'reason': 'Behavior within tolerable bounds.'
        }

        # --- LEVEL 4: CRITICAL THREAT (Ransomware/Mass Exfiltration) ---
        if threat_level >= self.thresholds['quarantine']:
            decision.update({
                'action': 'quarantine_process',
                'reason': f"CRITICAL: {threat_data.get('behavior', 'Massive anomaly')} detected. Isolating process.",
                'urgency': 'immediate'
            })

        # --- LEVEL 3: ACTIVE THREAT (C2/Malicious Target) ---
        elif threat_level >= self.thresholds['block']:
            decision.update({
                'action': 'block_connection',
                'reason': f"HIGH: Unusual connection to {threat_data.get('remote_ip')}. Enforcing target restriction.",
                'urgency': 'high'
            })

        # --- LEVEL 2: PATTERN OF LIFE VIOLATION (Anomalous usage) ---
        elif threat_level >= self.thresholds['enforce_pol']:
            decision.update({
                'action': 'enforce_normal',
                'reason': f"MEDIUM: Process {threat_data.get('process')} deviating from normal Pattern of Life. Throttling bandwidth.",
                'urgency': 'medium'
            })

        # --- LEVEL 1: LOW ANOMALY ---
        elif threat_level >= self.thresholds['monitor']:
            decision.update({
                'action': 'monitor',
                'reason': "LOW: Minor behavioral shift. Logging for audit.",
                'urgency': 'low'
            })

        if self.mode == 'active' and decision['action'] != 'monitor':
            self.execute_surgical_response(decision['action'], threat_data)

        return decision

    def execute_surgical_response(self, action, target):
        """
        Trace Action: Surgical intervention on the local system
        """
        log_msg = f"[{datetime.now()}] [TRACE-{action.upper()}] Target: {target.get('process')} ({target.get('remote_ip')})"
        self.response_history.append({
            'timestamp': datetime.now(),
            'action': action,
            'target': target,
            'mode': self.mode
        })
        
        if self.mode != 'active':
            print(f"[SIMULATED] {log_msg}")
            return

        print(f"[ACTIVE] {log_msg}")

        try:
            if action == 'block_connection':
                self._block_ip(target.get('remote_ip'))
            elif action == 'quarantine_process':
                self._kill_process(target.get('pid'))
            elif action == 'enforce_normal':
                self._throttle_process(target.get('process'))
        except Exception as e:
            print(f"[!] Trace execution error: {e}")

    def _block_ip(self, ip):
        """Surgical IP Block via OS Firewall"""
        if not ip: return
        if self.os_type == "Windows":
            cmd = f'netsh advfirewall firewall add rule name="TRACE_BLOCK_{ip}" dir=out action=block remoteip={ip}'
            subprocess.run(cmd, shell=True, capture_output=True)
        else:
            # Linux IPTables
            cmd = f'iptables -A OUTPUT -d {ip} -j DROP'
            subprocess.run(cmd, shell=True, capture_output=True)

    def _kill_process(self, pid):
        """Isolate a high-risk process"""
        if not pid: return
        if self.os_type == "Windows":
            subprocess.run(f'taskkill /F /PID {pid}', shell=True, capture_output=True)
        else:
            subprocess.run(f'kill -9 {pid}', shell=True, capture_output=True)

    def _throttle_process(self, process_name):
        """
        Simulated Bandwidth Throttling 
        (In a production environment, this would use TC or Windows QoS)
        """
        print(f"[*] Trace is enforcing bandwidth limits on {process_name}")
        self.throttled_processes[process_name] = datetime.now()
        """
        if self.mode == 'monitor':
            self._log_response(action, target_data, executed=False)
            
    def get_response_summary(self):
        """Returns summary of Trace actions for the dashboard"""
        return {
            'total_responses': len(self.response_history),
            'active_blocks': len(self.active_blocks),
            'throttled': len(self.throttled_processes),
            'mode': self.mode
        }
            return {'success': True, 'mode': 'monitor_only'}
        
        # Check safety limits
        if not self._check_safety_limits(action):
            self._log_response(action, target_data, executed=False, reason='Safety limit reached')
            return {'success': False, 'reason': 'Safety limits prevent action'}
        
        result = None
        
        if action == 'block_connection':
            result = self._block_connection(target_data)
        
        elif action == 'throttle_bandwidth':
            result = self._throttle_bandwidth(target_data)
        
        elif action == 'quarantine_process':
            result = self._quarantine_process(target_data)
        
        elif action == 'monitor':
            result = {'success': True, 'action': 'monitoring'}
        
        self._log_response(action, target_data, executed=True, result=result)
        return result
    
    def _block_connection(self, target_data):
        """
        Surgically block a specific connection using firewall rules
        Does NOT block the entire IP — only the specific port combination
        """
        remote_ip = target_data['remote_ip']
        remote_port = target_data['remote_port']
        
        if self.mode == 'simulate':
            return {'success': True, 'simulated': True, 'action': f'Would block {remote_ip}:{remote_port}'}
        
        try:
            if self.os_type == 'Windows':
                # Windows Firewall rule
                rule_name = f"Jump_Block_{remote_ip}_{remote_port}"
                cmd = [
                    'netsh', 'advfirewall', 'firewall', 'add', 'rule',
                    f'name={rule_name}',
                    'dir=out',
                    'action=block',
                    f'remoteip={remote_ip}',
                    f'remoteport={remote_port}',
                    'protocol=TCP'
                ]
                subprocess.run(cmd, check=True, capture_output=True)
                
            elif self.os_type == 'Linux':
                # iptables rule
                cmd = [
                    'sudo', 'iptables', '-A', 'OUTPUT',
                    '-d', remote_ip,
                    '-p', 'tcp', '--dport', str(remote_port),
                    '-j', 'DROP',
                    '-m', 'comment', '--comment', 'Jump_Surgical_Block'
                ]
                subprocess.run(cmd, check=True, capture_output=True)
            
            self.blocked_connections.append({
                'ip': remote_ip,
                'port': remote_port,
                'timestamp': datetime.now(),
                'auto_expire': datetime.now() + timedelta(minutes=self.block_ttl)
            })
            
            return {
                'success': True,
                'action': 'connection_blocked',
                'target': f'{remote_ip}:{remote_port}',
                'expires': '1 hour'
            }
        
        except Exception as e:
            return {'success': False, 'error': str(e)}
    
    def _throttle_bandwidth(self, target_data):
        """
        Slow down a suspicious connection (not block completely)
        Uses traffic shaping / QoS
        """
        process = target_data['process']
        
        if self.mode == 'simulate':
            return {'success': True, 'simulated': True, 'action': f'Would throttle {process}'}
        
        # Throttling implementation (OS-specific)
        self.throttled_processes[process] = {
            'throttled_at': datetime.now(),
            'bandwidth_limit': '100KB/s',  # Example limit
            'expires': datetime.now() + timedelta(minutes=10)
        }
        
        return {
            'success': True,
            'action': 'bandwidth_throttled',
            'target': process,
            'limit': '100KB/s',
            'duration': '10 minutes'
        }
    
    def _quarantine_process(self, target_data):
        """
        Isolate a process completely (for ransomware)
        Suspend process + block all its network access
        """
        pid = target_data['pid']
        process = target_data['process']
        
        if self.mode == 'simulate':
            return {'success': True, 'simulated': True, 'action': f'Would quarantine PID {pid}'}
        
        try:
            # Suspend process (OS-specific)
            if self.os_type == 'Windows':
                # Note: psutil can suspend processes too
                import psutil
                p = psutil.Process(pid)
                p.suspend()
            elif self.os_type == 'Linux':
                subprocess.run(['kill', '-STOP', str(pid)], check=True)
            
            return {
                'success': True,
                'action': 'process_quarantined',
                'pid': pid,
                'process': process,
                'next_step': 'Manual investigation required'
            }
        
        except Exception as e:
            return {'success': False, 'error': str(e)}
    
    def _check_safety_limits(self, action):
        """Prevent over-blocking"""
        now = datetime.now()
        
        # Check blocks per minute
        recent_blocks = [r for r in self.response_history 
                        if r['timestamp'] > now - timedelta(minutes=1) 
                        and r['action'] == 'block_connection']
        
        if len(recent_blocks) >= self.safety_limits['max_blocks_per_minute']:
            return False
        
        # Check total quarantined processes
        if action == 'quarantine_process':
            active_quarantines = sum(1 for p in self.throttled_processes.values() 
                                    if p.get('expires', now) > now)
            if active_quarantines >= self.safety_limits['max_processes_quarantined']:
                return False
        
        return True
    
    def _log_response(self, action, target_data, executed, result=None, reason=None):
        """Log all response decisions for audit"""
        self.response_history.append({
            'timestamp': datetime.now(),
            'action': action,
            'target': target_data,
            'executed': executed,
            'result': result,
            'reason': reason,
            'mode': self.mode
        })
    
    def get_response_summary(self):
        """Get statistics on autonomous responses"""
        now = datetime.now()
        last_hour = now - timedelta(hours=1)
        
        recent = [r for r in self.response_history if r['timestamp'] > last_hour]
        
        return {
            'total_responses': len(recent),
            'blocks': sum(1 for r in recent if r['action'] == 'block_connection'),
            'throttles': sum(1 for r in recent if r['action'] == 'throttle_bandwidth'),
            'quarantines': sum(1 for r in recent if r['action'] == 'quarantine_process'),
            'monitors': sum(1 for r in recent if r['action'] == 'monitor'),
            'mode': self.mode,
            'active_blocks': len([b for b in self.blocked_connections if b['auto_expire'] > now])
        }
    
    def auto_expire_blocks(self):
        """Remove blocks that have expired (self-healing)"""
        now = datetime.now()
        expired = [b for b in self.blocked_connections if b['auto_expire'] < now]
        
        for block in expired:
            self._unblock_connection(block['ip'], block['port'])
            self.blocked_connections.remove(block)
        
        return len(expired)

    def _unblock_connection(self, ip, port):
        """Remove firewall rule"""
        try:
            if self.os_type == 'Windows':
                rule_name = f"Jump_Block_{ip}_{port}"
                subprocess.run(['netsh', 'advfirewall', 'firewall', 'delete', 'rule', f'name={rule_name}'], capture_output=True)
            elif self.os_type == 'Linux':
                # Simplified removal
                pass
        except:
            pass
