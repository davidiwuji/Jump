import math
import statistics
import time
from collections import deque

class KillChainTracker:
    """Tracks the progression of threats through MITRE ATT&CK stages."""
    def __init__(self):
        self.stages = {
            "Reconnaissance": 0,
            "Resource Development": 0,
            "Initial Access": 0,
            "Execution": 0,
            "Persistence": 0,
            "Privilege Escalation": 0,
            "Defense Evasion": 0,
            "Credential Access": 0,
            "Discovery": 0,
            "Lateral Movement": 0,
            "Collection": 0,
            "Command and Control": 0,
            "Exfiltration": 0,
            "Impact": 0
        }
        self.last_update = time.time()
        self.active_threats = {} # IP -> set of stages

    def add_event(self, tactic, remote_ip=None):
        if tactic in self.stages:
            self.stages[tactic] += 1
            if remote_ip:
                if remote_ip not in self.active_threats:
                    self.active_threats[remote_ip] = set()
                self.active_threats[remote_ip].add(tactic)
            self.last_update = time.time()

    def get_kill_chain_score(self):
        # Decay stages over time (simple version)
        elapsed = time.time() - self.last_update
        if elapsed > 300: # 5 minutes cooling
            for s in self.stages:
                self.stages[s] = max(0, self.stages[s] - 1)
            self.last_update = time.time()

        # Calculate score based on breadth of stages reached
        # A threat that hits Discovery AND C2 is much worse than just Discovery twice
        reached_stages = sum(1 for v in self.stages.values() if v > 0)
        
        # Check for critical sequences (e.g., Discovery -> Exfiltration)
        multiplier = 1.0
        if self.stages["Discovery"] > 0 and self.stages["Exfiltration"] > 0:
            multiplier = 1.5
        if self.stages["Command and Control"] > 0 and self.stages["Exfiltration"] > 0:
            multiplier = 2.0

        score = reached_stages * 15 * multiplier
        return min(100, score)

class ScoringEngine:
    def __init__(self, suspicious_ports, safe_processes, mitre_mappings):
        self.suspicious_ports = suspicious_ports
        self.safe_processes = safe_processes
        self.mitre_mappings = mitre_mappings
        self.learning_complete = False
        self.kill_chain = KillChainTracker()
        self.threat_history = deque(maxlen=50) # Recent scores for smoothing

    def calculate_threat_score(self, current_metrics, baseline_data, connections, alerts):
        """
        Orchestrated threat scoring using modular sub-detectors.
        """
        if not self.learning_complete:
            return 5, ["System in learning mode (Discovery baseline)"]

        # 1. Statistical Anomaly Score (Weight: 35%)
        stat_score, stat_reasons = self._get_statistical_score(current_metrics, baseline_data)
        
        # 2. Behavioral/Connection Score (Weight: 35%)
        beh_score, beh_reasons = self._get_behavioral_score(connections)
        
        # 3. Alert Momentum & Kill Chain Score (Weight: 40%)
        # Map alerts to MITRE tactics first
        for alert in alerts:
            tactic = alert.get('mitre_attack', {}).get('tactic')
            if tactic:
                self.kill_chain.add_event(tactic, alert.get('source_ip'))
        
        kc_score = self.kill_chain.get_kill_chain_score()
        
        # Composite calculation with non-linear escalation
        # We use a weighted average but also account for the highest individual risk
        weighted_score = (stat_score * 0.35) + (beh_score * 0.35) + (kc_score * 0.30)
        max_component = max(stat_score, beh_score, kc_score)
        
        # Risk Escalation: if multiple components are active, boost the score significantly
        active_components = sum(1 for s in [stat_score, beh_score, kc_score] if s > 15)
        escalation_factor = 1.0 + (0.35 * (active_components - 1)) if active_components > 1 else 1.0
        
        # Final raw score is a blend of weighted and max
        raw_score = max(weighted_score, max_component * 0.75) * escalation_factor
        
        # Global Kill Chain Escalation
        if kc_score >= 30:
            raw_score *= 1.4
            
        final_score = min(100, int(raw_score))
        
        reasons = stat_reasons + beh_reasons
        if kc_score > 20:
            reasons.append(f"Kill Chain Progression detected (Level: {kc_score:.0f})")

        return final_score, reasons

    def _get_statistical_score(self, current_metrics, baseline_data):
        score = 0
        reasons = []
        max_z = 0
        
        metrics_to_check = ['bytes_sent', 'bytes_recv', 'connection_count']
        z_scores = []

        for metric in metrics_to_check:
            val = current_metrics.get(metric, 0)
            mean = baseline_data.get(metric, {}).get('mean', 0)
            stdev = baseline_data.get(metric, {}).get('stdev', 1) or 1
            z = abs((val - mean) / stdev)
            z_scores.append(z)
            if z > max_z: max_z = z

        if max_z > 3.0:
            # Multivariate boost: if multiple metrics are anomalous, score higher
            anomalous_count = sum(1 for z in z_scores if z > 2.0)
            score = min(100, int((max_z - 2.0) * 15 * (1 + 0.2 * anomalous_count)))
            reasons.append(f"Statistical Anomaly: Max Z-Score {max_z:.1f} ({anomalous_count} metrics affected)")
            
        return score, reasons

    def _get_behavioral_score(self, connections):
        score = 0
        reasons = []
        
        sus_ports_found = set()
        unknown_procs = set()
        ext_connections = 0

        for c in connections:
            port = c.get('remote_port')
            proc = c.get('process', '').lower()
            ip = c.get('remote_ip', '')

            if port in self.suspicious_ports:
                sus_ports_found.add(f"{port} ({self.suspicious_ports[port]})")
            
            if proc and not any(safe in proc for safe in self.safe_processes):
                unknown_procs.add(proc)
            
            if not self._is_private_ip(ip):
                ext_connections += 1

        if sus_ports_found:
            score += min(70, len(sus_ports_found) * 35)
            reasons.append(f"Suspicious Ports active: {', '.join(sus_ports_found)}")
            
        if unknown_procs:
            score += min(50, len(unknown_procs) * 25)
            reasons.append(f"Network traffic from {len(unknown_procs)} unknown processes")
            
        if ext_connections > 20: # Threshold for high external activity
            score += 15
            reasons.append(f"High external connection volume: {ext_connections}")

        return score, reasons

    def calculate_zero_trust_health(self, connections, system_info, current_metrics, threat_score):
        """
        Granular Zero Trust Layer Scoring aligned with CISA Maturity Model.
        """
        scores = {
            "identity": 100,
            "device": 100,
            "network": 100,
            "application": 100,
            "data": 100
        }

        # 1. Identity (Authentication/Authorization context)
        # Penalize for unknown processes making external calls (shadow IT/unauthorized apps)
        unknown_procs = sum(1 for c in connections if not any(safe in c.get('process', '').lower() for safe in self.safe_processes))
        scores["identity"] -= min(40, unknown_procs * 8)

        # 2. Device (Posture and Health)
        cpu = current_metrics.get('cpu_percent', 0)
        ram = current_metrics.get('memory_percent', 0)
        if cpu > 85: scores["device"] -= 20
        if ram > 90: scores["device"] -= 20
        # If platform is unknown or suspicious
        if system_info.get('platform') not in ['Windows', 'Linux', 'Darwin']:
            scores["device"] -= 10

        # 3. Network (Segmentation and Encryption)
        # Penalize for high volume of unencrypted/suspicious port traffic
        sus_ports = sum(1 for c in connections if c.get('remote_port') in self.suspicious_ports)
        scores["network"] -= min(50, sus_ports * 15)
        # Penalty for high threat score impact on network trust
        if threat_score > 60:
            scores["network"] -= 20

        # 4. Application (Workload Security)
        # Penalize for threat score and anomalous process behavior
        scores["application"] -= min(60, int(threat_score * 0.7))
        
        # 5. Data (Inventory and Exfiltration)
        # Heavy penalty for upload anomalies (Data Exfiltration)
        upload_z = current_metrics.get('upload_z', 0)
        if upload_z > 3.0:
            scores["data"] -= min(70, int((upload_z - 2.0) * 20))

        # Final smoothing
        for k in scores:
            scores[k] = max(0, min(100, scores[k]))

        overall = int(sum(scores.values()) / 5)
        return overall, scores

    def calculate_connection_trust(self, conn, global_threat_score):
        """
        Per-connection trust score using micro-heuristics.
        """
        trust = 100
        reasons = []

        port = conn.get('remote_port')
        proc = conn.get('process', '').lower()
        ip = conn.get('remote_ip', '')

        # Critical Port Check
        if port in self.suspicious_ports:
            impact = 40
            if port in [4444, 31337, 1337]: impact = 60 # Known backdoor ports
            trust -= impact
            reasons.append(f"Suspicious Port: {self.suspicious_ports[port]}")

        # Process Integrity
        if not any(safe in proc for safe in self.safe_processes):
            trust -= 20
            reasons.append("Unknown/Unsigned Process")

        # Location Risk
        if not self._is_private_ip(ip):
            trust -= 10
            # If we had GeoIP, we'd add it here
            
        # Global Pressure
        if global_threat_score > 40:
            penalty = int((global_threat_score - 40) * 0.5)
            trust -= penalty
            reasons.append(f"Global Risk Pressure (-{penalty})")

        return max(0, trust), reasons

    def _is_private_ip(self, ip):
        if not ip or ip in ["127.0.0.1", "::1", "0.0.0.0"]: return True
        parts = ip.split('.')
        if len(parts) == 4:
            try:
                if parts[0] == '10': return True
                if parts[0] == '172' and 16 <= int(parts[1]) <= 31: return True
                if parts[0] == '192' and parts[1] == '168': return True
            except: pass
        return False
