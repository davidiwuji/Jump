import re
import os
from datetime import datetime

class TraceEMAIL:
    """Dynamic Email threat detection and response"""
    
    def __init__(self, pol_engine):
        self.pol = pol_engine
        self.known_senders = set()
        self.email_patterns = {}
        self.email_ports = [25, 465, 587, 110, 143, 993, 995]
        self.email_keywords = ['mail', 'outlook', 'thunderbird', 'smtp', 'imap', 'pop3', 'mta', 'exchange']

    def _is_email_behavior(self, proc_name, connection):
        """
        Heuristically detect if a process is an email client or MTA
        """
        name_lower = proc_name.lower()
        remote_port = connection.get('remote_port', 0)
        
        # 1. Keyword detection
        for kw in self.email_keywords:
            if kw in name_lower:
                return True, f"Email Client ({kw.capitalize()})"
        
        # 2. Port-based heuristic
        if remote_port in self.email_ports:
            return True, f"Mail Protocol (Port {remote_port})"
            
        return False, None
    
    def analyze_network_connection(self, connection):
        """
        Derive email insights from network telemetry using heuristics
        """
        process = connection.get('process', 'unknown')
        is_email, email_type = self._is_email_behavior(process, connection)
        
        if is_email:
            # Simulate an email analysis from this connection
            return self.analyze_email({
                'from': f"external@{connection.get('remote_ip')}",
                'to': 'internal-user@jump.local',
                'subject': f'Heuristic Analysis of {email_type}',
                'body': f"Connection observed from process {process}",
                'connection_info': connection
            })
        return None

    def scan_system_for_email_activity(self, process_stats, connections):
        """
        Audit the entire system for Email-related indicators
        """
        active_email = []
        
        # Check all active connections for mail protocols
        for conn in connections:
            process = conn.get('process', 'unknown')
            is_email, email_type = self._is_email_behavior(process, conn)
            
            if is_email:
                active_email.append({
                    'process': process,
                    'type': email_type,
                    'remote_ip': conn.get('remote_ip'),
                    'port': conn.get('remote_port')
                })
        
        return {
            'active_email_services': active_email,
            'summary': f"Heuristically identified {len(active_email)} active email flows."
        }

    def analyze_email(self, email_data):
        """
        Analyze email for threats
        email_data: {from, to, subject, body, attachments, headers}
        """
        threats = []
        risk_score = 0
        
        # 1. Spear-phishing indicators
        phishing = self._detect_spear_phishing(email_data)
        if phishing['detected']:
            threats.append(phishing)
            risk_score += phishing['score']
        
        # 2. Account takeover
        takeover = self._detect_account_takeover(email_data)
        if takeover['detected']:
            threats.append(takeover)
            risk_score += takeover['score']
        
        # 3. Malicious attachments
        if email_data.get('attachments'):
            attachment_threat = self._analyze_attachments(email_data['attachments'])
            if attachment_threat['detected']:
                threats.append(attachment_threat)
                risk_score += attachment_threat['score']
        
        # 4. URL analysis
        urls = self._extract_urls(email_data.get('body', ''))
        if urls:
            url_threat = self._analyze_urls(urls)
            if url_threat['detected']:
                threats.append(url_threat)
                risk_score += url_threat['score']
        
        return {
            'is_threat': risk_score > 50,
            'risk_score': min(100, risk_score),
            'threats': threats,
            'recommended_action': self._decide_email_action(risk_score)
        }
    
    def _detect_spear_phishing(self, email_data):
        """Detect targeted phishing"""
        score = 0
        indicators = []
        
        sender = email_data['from']
        subject = email_data.get('subject', '')
        body = email_data.get('body', '')
        
        # Check if sender is impersonating internal domain
        if '@' in sender:
            domain = sender.split('@')[1]
            # Typosquatting detection (e.g., goog1e.com vs google.com)
            if self._is_typosquatted_domain(domain):
                score += 40
                indicators.append(f"Typosquatted domain: {domain}")
        
        # Urgency language
        urgency_keywords = ['urgent', 'immediate', 'action required', 'verify', 'suspended', 'expire']
        urgency_count = sum(1 for kw in urgency_keywords if kw in subject.lower() or kw in body.lower())
        
        if urgency_count >= 2:
            score += 25
            indicators.append("Urgent language detected")
        
        # Credential phishing
        cred_keywords = ['password', 'login', 'verify', 'account', 'confirm']
        if any(kw in body.lower() for kw in cred_keywords):
            score += 20
            indicators.append("Credential request detected")
        
        return {
            'detected': score > 30,
            'type': 'spear_phishing',
            'mitre_id': 'T1566', # Phishing
            'score': score,
            'indicators': indicators
        }
    
    def _detect_account_takeover(self, email_data):
        """Detect if account has been compromised"""
        score = 0
        indicators = []
        
        sender = email_data['from']
        
        # Simplified: check if sender is known but behaving oddly
        if sender in self.known_senders:
            # Check for unusual recipients
            to_addresses = email_data.get('to', [])
            if isinstance(to_addresses, str):
                to_addresses = [to_addresses]
            
            # Mass sending to external addresses (unusual)
            external_recipients = [addr for addr in to_addresses if not self._is_internal_address(addr)]
            
            if len(external_recipients) > 10:
                score += 50
                indicators.append(f"Mass email to {len(external_recipients)} external recipients")
        
        return {
            'detected': score > 40,
            'type': 'account_takeover',
            'mitre_id': 'T1114', # Email Collection
            'score': score,
            'indicators': indicators
        }
    
    def _analyze_attachments(self, attachments):
        """Check for malicious attachments"""
        score = 0
        indicators = []
        
        dangerous_extensions = ['.exe', '.scr', '.bat', '.cmd', '.vbs', '.js', '.jar', '.zip', '.rar']
        
        for attachment in attachments:
            filename = attachment.get('filename', '')
            
            # Check extension
            for ext in dangerous_extensions:
                if filename.lower().endswith(ext):
                    score += 40
                    indicators.append(f"Dangerous file type: {filename}")
            
            # Check for double extension (document.pdf.exe)
            if filename.count('.') > 1:
                score += 20
                indicators.append(f"Double extension: {filename}")
        
        return {
            'detected': score > 30,
            'type': 'malicious_attachment',
            'score': score,
            'indicators': indicators
        }
    
    def _extract_urls(self, text):
        """Extract URLs from email body"""
        url_pattern = r'https?://[^\s<>"{}|\\^`\[\]]+'
        return re.findall(url_pattern, text)
    
    def _analyze_urls(self, urls):
        """Check URLs for threats"""
        score = 0
        indicators = []
        
        for url in urls:
            # Check for URL shorteners (hide real destination)
            shorteners = ['bit.ly', 'tinyurl', 'goo.gl', 't.co']
            if any(shortener in url for shortener in shorteners):
                score += 15
                indicators.append(f"URL shortener detected: {url}")
            
            # Check for IP-based URLs (suspicious)
            if re.search(r'https?://\d+\.\d+\.\d+\.\d+', url):
                score += 25
                indicators.append(f"IP-based URL: {url}")
        
        return {
            'detected': score > 20,
            'type': 'malicious_urls',
            'score': score,
            'indicators': indicators
        }
    
    def _is_typosquatted_domain(self, domain):
        """Detect typosquatting"""
        known_domains = ['google.com', 'microsoft.com', 'apple.com', 'amazon.com']
        
        for known in known_domains:
            distance = self._levenshtein_distance(domain, known)
            if distance == 1:  # One character different
                return True
        
        return False
    
    def _levenshtein_distance(self, s1, s2):
        """Calculate edit distance between strings"""
        if len(s1) < len(s2):
            return self._levenshtein_distance(s2, s1)
        
        if len(s2) == 0:
            return len(s1)
        
        previous_row = range(len(s2) + 1)
        for i, c1 in enumerate(s1):
            current_row = [i + 1]
            for j, c2 in enumerate(s2):
                insertions = previous_row[j + 1] + 1
                deletions = current_row[j] + 1
                substitutions = previous_row[j] + (c1 != c2)
                current_row.append(min(insertions, deletions, substitutions))
            previous_row = current_row
        
        return previous_row[-1]
    
    def _is_internal_address(self, email):
        """Check if email is internal"""
        internal_domains = ['yourcompany.com', 'yourdomain.com']
        return any(domain in email for domain in internal_domains)
    
    def _decide_email_action(self, risk_score):
        """Decide what to do with email"""
        if risk_score > 80:
            return 'quarantine'  # Remove from inbox entirely
        elif risk_score > 60:
            return 'hold'  # Hold for review
        elif risk_score > 40:
            return 'warn'  # Deliver with warning banner
        else:
            return 'deliver'  # Normal delivery
