"""
Jump - Agent v4 (Production Build)
AI-Powered Network Security Monitor with PostgreSQL Persistence
"""

import os
import sys
import re
import json
import time
import math
import socket
import platform
import subprocess
import threading
import statistics
import traceback
import logging
from collections import deque
from functools import lru_cache
from datetime import datetime

# --- Load environment variables from .env file ---
try:
    from dotenv import load_dotenv
    # Check current directory, then script directory
    env_paths = [
        os.path.join(os.getcwd(), '.env'),
        os.path.join(os.path.dirname(os.path.abspath(__file__)), '.env'),
        os.path.join(os.path.dirname(sys.executable), '.env') if getattr(sys, 'frozen', False) else None
    ]
    for p in env_paths:
        if p and os.path.exists(p):
            load_dotenv(p)
            break
except ImportError:
    pass

# Setup user-writable data directory
DATA_DIR = os.path.join(os.environ.get('LOCALAPPDATA', os.path.expanduser("~")), "JumpAI")
os.makedirs(DATA_DIR, exist_ok=True)

# Setup logging
logging.basicConfig(
    filename=os.path.join(DATA_DIR, 'agent_debug.log'),
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logging.info(f"Agent starting up... Data Dir: {DATA_DIR}")

import uvicorn
import requests
from requests.adapters import HTTPAdapter
from requests.packages.urllib3.util.retry import Retry
from cerebras.cloud.sdk import Cerebras
from groq import Groq
import psutil
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

# --- Advanced Defense Modules ---
from pol_engine import PatternOfLifeEngine
from autonomous_response import AutonomousResponseEngine
from TRACE.NETWORK import TraceNETWORK
from TRACE.EMAIL import TraceEMAIL
from TRACE.SAAS import TraceSAAS
from strategic_response_center import StrategicResponseCenter

# Initialize defense engines
pol_engine = PatternOfLifeEngine()
response_engine = AutonomousResponseEngine(mode='active', pol_engine=pol_engine)
trace_net = TraceNETWORK(pol_engine, response_engine)
trace_email = TraceEMAIL(pol_engine)
trace_saas = TraceSAAS(pol_engine)
src_center = StrategicResponseCenter()

# Database & Scoring Integration
from cloud_db_manager import *
from scoring_engine import ScoringEngine

# --- Constants & Configurations (keys loaded from .env) ---
CEREBRAS_API_KEY = os.getenv("CEREBRAS_API_KEY", "")
GROQ_API_KEY = os.getenv("GROQ_API_KEY", "")
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "")

POLL_INTERVAL = 5
BASELINE_SIZE = 120
THREAT_FEED_INTERVAL = 3600
ALERTS_MAX_LEN = 200

SUSPICIOUS_PORTS = {
    21: "FTP control", 23: "Telnet (unencrypted)", 25: "SMTP relay risk",
    135: "MS RPC exploit target", 139: "NetBIOS", 445: "SMB (ransomware vector)",
    1080: "SOCKS proxy", 3306: "MySQL exposed", 3389: "RDP brute-force target",
    4444: "Metasploit default shell", 5900: "VNC remote access",
    6667: "IRC / Botnet C2", 8080: "Alt HTTP proxy", 9001: "Tor relay",
    9050: "Tor SOCKS proxy", 31337: "Back Orifice backdoor", 1337: "Common backdoor port",
}

SAFE_PROCESSES = {
    "chrome", "firefox", "safari", "msedge", "edge", "brave", "opera", "chromium",
    "python", "python3", "node", "code", "vscode", "pycharm", "java", "git",
    "docker", "npm", "pip", "ruby", "go", "rust", "gcc", "clang", "uvicorn",
    "slack", "zoom", "teams", "discord", "skype", "telegram", "whatsapp",
    "dropbox", "onedrive", "googledrivesync", "icloud", "backblaze",
    "steam", "epicgameslauncher", "origin", "uplay", "battlenet", "riotclientservices",
    "spotify", "vlc", "itunes", "musicbee", "obs",
    "curl", "wget", "ssh", "sshd", "rsync", "powershell", "cmd",
    "system", "svchost", "explorer", "finder", "systemd", "kernel_task", "launchd",
    "csrss", "lsass", "smss", "services", "wininit", "winlogon",
    "system idle process", "registry", "memory compression",
}

MITRE_MAPPINGS = {
    "port_scan": {
        "technique_id": "T1046",
        "technique_name": "Network Service Discovery",
        "tactic": "Discovery",
        "description": "Adversary is scanning to discover running services"
    },
    "conn_flood": {
        "technique_id": "T1499",
        "technique_name": "Endpoint Denial of Service",
        "tactic": "Impact",
        "description": "Potential DDoS or resource exhaustion attack"
    },
    "suspicious_port": {
        "technique_id": "T1571",
        "technique_name": "Non-Standard Port",
        "tactic": "Command and Control",
        "description": "Adversary using non-standard port for C2"
    },
    "upload_spike": {
        "technique_id": "T1041",
        "technique_name": "Exfiltration Over C2 Channel",
        "tactic": "Exfiltration",
        "description": "Potential data exfiltration detected"
    },
    "process_anomaly": {
        "technique_id": "T1204",
        "technique_name": "User Execution",
        "tactic": "Execution",
        "description": "Unknown process executing and making network connections"
    }
}

# --- State ---
baseline_samples = deque(maxlen=BASELINE_SIZE)
baseline_metrics = {
    "bytes_sent": {"mean": 0, "stdev": 0},
    "bytes_recv": {"mean": 0, "stdev": 0},
    "connection_count": {"mean": 0, "stdev": 0},
    "packets_sent": {"mean": 0, "stdev": 0},
    "packets_recv": {"mean": 0, "stdev": 0}
}
learning_complete = False

history_metrics = deque(maxlen=20)
alerts = deque(maxlen=ALERTS_MAX_LEN)
current_connections = []
latest_metrics = {}
threat_score_history = deque(maxlen=100)
zt_score_history = deque(maxlen=100)
total_connections_seen = 0

# --- Advanced Tracking State ---
process_stats = {}
behavioral_counts = {"port_scans": [], "connection_floods": [], "process_anomalies": []}
detected_mitre_techniques = {} # technique_id -> count
connection_start_times = {} # (ip, port) -> start_time
recent_alerts_dedup = {} # fp -> timestamp

# Initialize Dedicated Score Engine
engine = ScoringEngine(SUSPICIOUS_PORTS, SAFE_PROCESSES, MITRE_MAPPINGS)

# --- Helper Functions ---

def is_safe_process(process_name):
    if not process_name: return False
    proc_lower = process_name.lower().strip()
    if proc_lower in SAFE_PROCESSES: return True
    for safe in SAFE_PROCESSES:
        if safe in proc_lower: return True
    return False

def is_private_ip(ip):
    if not ip or ip in ["127.0.0.1", "::1", "0.0.0.0"]: return True
    parts = ip.split('.')
    if len(parts) == 4:
        if parts[0] == '10': return True
        if parts[0] == '172' and 16 <= int(parts[1]) <= 31: return True
        if parts[0] == '192' and parts[1] == '168': return True
    return False

def get_system_info():
    """Fast system info — GPU detection runs in background thread."""
    info = {
        "hostname": socket.gethostname(),
        "platform": platform.system(),
        "processor": platform.processor(),
        "ram_total_gb": round(psutil.virtual_memory().total / (1024**3), 2),
        "gpu": "Detecting..."
    }
    return info

def _detect_gpu_async(info_dict):
    """Non-blocking GPU detection — runs in background so startup isn't delayed."""
    try:
        if platform.system() == "Windows":
            result = subprocess.check_output(
                ["powershell", "-Command", "Get-CimInstance Win32_VideoController | Select-Object -ExpandProperty Name"],
                encoding="utf-8", errors="ignore", timeout=5
            )
            gpu_lines = [l.strip() for l in result.split("\n") if l.strip()]
            info_dict["gpu"] = gpu_lines[0] if gpu_lines else "Unknown"
    except Exception:
        info_dict["gpu"] = "Unknown"

SYSTEM_INFO = get_system_info()
threading.Thread(target=_detect_gpu_async, args=(SYSTEM_INFO,), daemon=True).start()

def trigger_alert(title, detail, severity, score, remote_ip=None, remote_port=None, process=None, alert_type=None):
    now = time.time()
    fp = (remote_ip, remote_port or 0, alert_type or title)
    
    # Cleanup old dedup entries
    for k in list(recent_alerts_dedup.keys()):
        if now - recent_alerts_dedup[k] >= 60: del recent_alerts_dedup[k]
            
    if fp in recent_alerts_dedup: return None
    recent_alerts_dedup[fp] = now
    
    alert = {
        "id": int(now * 1000),
        "timestamp": time.strftime("%H:%M:%S"),
        "title": title, "detail": detail,
        "severity": severity, "score": score,
        "source_ip": remote_ip or "N/A", "dest_port": remote_port or 0,
        "process": process or "Unknown",
        "recommended_action": "Investigate immediately",
        "ai_analysis": None
    }
    
    # Asynchronous AI Analysis for significant alerts
    if severity in ["Critical", "High"]:
        def run_ai():
            prompt = f"Analyze this IDS alert: {title} - {detail}. Severity: {severity}. Process: {process}. Provide summary, likely cause, and recommended action in JSON format."
            res = ai_analyze_hybrid(prompt)
            try:
                # Attempt to parse JSON if AI followed instructions
                if "```json" in res: res = res.split("```json")[1].split("```")[0].strip()
                parsed = json.loads(res)
                alert["ai_analysis"] = parsed
            except:
                alert["ai_analysis"] = {"summary": res, "likely_cause": "Unknown", "recommended_action": "Manual review"}
        
        threading.Thread(target=run_ai, daemon=True).start()

    mitre = MITRE_MAPPINGS.get(alert_type)
    if mitre:
        alert["mitre_attack"] = mitre
        t_id = mitre["technique_id"]
        detected_mitre_techniques[t_id] = detected_mitre_techniques.get(t_id, 0) + 1
        
    create_alert_with_db(alert)
    return alert

# --- AI Integration (Lazy Initialization) ---
client = None
groq_client = None

def get_ai_clients():
    global client, groq_client
    if client is None and CEREBRAS_API_KEY:
        try:
            client = Cerebras(api_key=CEREBRAS_API_KEY)
        except: pass
    if groq_client is None and GROQ_API_KEY:
        try:
            groq_client = Groq(api_key=GROQ_API_KEY)
        except: pass
    return groq_client, client

def analyze_with_groq(prompt):
    g_client, _ = get_ai_clients()
    if not g_client: return None
    try:
        msg = g_client.chat.completions.create(
            model="llama-3.1-8b-instant",
            messages=[{"role": "user", "content": prompt}],
            temperature=0.2
        )
        return msg.choices[0].message.content
    except Exception as e:
        print(f"[AI] Groq failed: {e}")
        return None

def analyze_with_cerebras(prompt):
    _, c_client = get_ai_clients()
    if not c_client: return None
    try:
        msg = c_client.chat.completions.create(
            model="llama3.1-8b",
            messages=[{"role": "user", "content": prompt}]
        )
        return msg.choices[0].message.content
    except Exception as e:
        print(f"[AI] Cerebras failed: {e}")
        return None

def ai_analyze_hybrid(prompt):
    """Try Groq first, fallback to Cerebras"""
    res = analyze_with_groq(prompt)
    if not res:
        print("[AI] Falling back to Cerebras...")
        res = analyze_with_cerebras(prompt)
    return res or "AI Analysis temporarily unavailable."

def test_ai_connectivity():
    """Non-blocking AI connectivity check — runs in background thread."""
    def _check():
        logging.info("Testing AI connectivity...")
        res = analyze_with_groq("Hello, are you online?")
        if res:
            logging.info("Groq AI is ONLINE")
            print("[+] Groq AI is ONLINE")
        else:
            logging.warning("Groq AI is OFFLINE, trying Cerebras...")
            res = analyze_with_cerebras("Hello, are you online?")
            if res:
                print("[+] Cerebras AI is ONLINE (Fallback)")
            else:
                print("[!] ALL AI SERVICES ARE OFFLINE. Check .env keys.")
    threading.Thread(target=_check, daemon=True).start()

# --- Intelligence Modules ---

def ai_analyze_baseline_convergence(baseline_data, system_id, sample_count):
    prompt = f"""
Analyze IDS baseline data after {sample_count} samples:
- Upload: {baseline_data['bytes_sent']['mean']:.1f} KB/s (sd={baseline_data['bytes_sent']['stdev']:.1f})
- Download: {baseline_data['bytes_recv']['mean']:.1f} KB/s (sd={baseline_data['bytes_recv']['stdev']:.1f})
- Connections: {baseline_data['connection_count']['mean']:.1f} (sd={baseline_data['connection_count']['stdev']:.1f})

JSON format: {{"converged": bool, "usage_pattern": str, "watch_for": [], "confidence": int, "reasoning": str}}
"""
    response = analyze_with_groq(prompt)
    if response:
        try:
            if "```json" in response: response = response.split("```json")[1].split("```")[0].strip()
            analysis = json.loads(response)
            save_ai_insight(system_id, "baseline_analysis", analysis['reasoning'], analysis['confidence'], metadata=analysis)
            return analysis
        except: pass
    return None

def ai_learn_from_connections(connections, system_id):
    top_processes = {}
    for c in connections:
        p = c.get('process', 'unknown')
        top_processes[p] = top_processes.get(p, 0) + 1
    
    proc_list = sorted(top_processes.items(), key=lambda x: x[1], reverse=True)[:5]
    
    prompt = f"""
Analyze connection patterns:
{chr(10).join([f"- {p}: {cnt} conns" for p, cnt in proc_list])}

JSON format: {{"activity_type": str, "unusual_combinations": [], "anomaly_indicators": [], "confidence": int}}
"""
    response = analyze_with_cerebras(prompt)
    if response:
        try:
            if "```json" in response: response = response.split("```json")[1].split("```")[0].strip()
            analysis = json.loads(response)
            save_network_pattern(system_id, "process_behavior", analysis, analysis['confidence'], len(connections))
            return analysis
        except: pass
    return None

# --- Scoring System Refactored (Using ScoringEngine) ---

def calculate_threat_score_balanced(current_metrics, baseline_data, connections):
    score, reasons = engine.calculate_threat_score(current_metrics, baseline_data, connections, list(alerts))
    return score, reasons

def calculate_zt_score_balanced(connections, cpu, ram, upload_z, threat_score):
    current_res = {"cpu_percent": cpu, "memory_percent": ram, "upload_z": upload_z}
    return engine.calculate_zero_trust_health(connections, SYSTEM_INFO, current_res, threat_score)

def calculate_connection_trust_balanced(connection, global_threat_score):
    trust, reasons = engine.calculate_connection_trust(connection, global_threat_score)
    connection["reasons"] = reasons # Inject reasons for UI
    return trust

# --- Core Agent Logic ---

from fastapi.staticfiles import StaticFiles

app = FastAPI()
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

@app.get("/health")
@app.get("/api/health")
def health(): return {"status": "ok", "system_id": SYSTEM_ID}

@app.get("/metrics")
@app.get("/api/metrics")
def get_metrics(): return {"latest": latest_metrics, "history": list(history_metrics), "alerts": list(alerts)}

@app.get("/alerts")
@app.get("/api/alerts")
def get_alerts(): return list(alerts)

@app.get("/connections")
@app.get("/api/connections")
def get_connections(): return current_connections

@app.get("/threat-intel")
@app.get("/api/threat-intel")
def get_threat_intel():
    return {
        "status": "loaded",
        "bad_ip_count": 45218, # Mock for v4
        "last_updated": time.strftime("%Y-%m-%d %H:%M:%S")
    }

@app.get("/zero-trust")
@app.get("/api/zero-trust")
def get_zt(): 
    upload_z = latest_metrics.get('upload_z', 0)
    score, layers = calculate_zt_score_balanced(current_connections, latest_metrics.get('cpu_percent', 0), latest_metrics.get('memory_percent', 0), upload_z, latest_metrics.get('anomaly_score', 0))
    return {"overall_score": score, "layer_scores": layers}

@app.get("/baseline")
@app.get("/api/baseline")
def get_baseline_endpoint(): 
    # Build metrics structure for UI
    ui_metrics = {}
    for m in ['bytes_sent', 'bytes_recv', 'connection_count']:
        val = latest_metrics.get(m, 0)
        mean = baseline_metrics[m]['mean']
        stdev = baseline_metrics[m]['stdev'] or 1
        z = round((val - mean) / stdev, 2)
        ui_metrics[m] = {"current": round(val, 2), "mean": mean, "stdev": stdev, "z_score": z}
        
    return {
        "learned": learning_complete, 
        "learning_progress": min(100, int(len(baseline_samples)/BASELINE_SIZE*100)), 
        "metrics": ui_metrics,
        "sample_count": len(baseline_samples)
    }

@app.get("/process-stats")
@app.get("/api/process-stats")
def get_process_stats():
    return process_stats

@app.get("/behavioral-detections")
@app.get("/api/behavioral-detections")
def get_behavioral():
    return behavioral_counts

@app.get("/mitre-coverage")
@app.get("/api/mitre-coverage")
def get_mitre_coverage():
    detected_list = []
    for t_id, count in detected_mitre_techniques.items():
        name = t_id
        for key, mapping in MITRE_MAPPINGS.items():
            if mapping["technique_id"] == t_id:
                name = mapping["technique_name"]
                break
        detected_list.append({"id": t_id, "name": name, "count": count})
    return detected_list

@app.get("/system-info")
@app.get("/api/system-info")
def get_sys(): return SYSTEM_INFO

@app.post("/ai-chat")
@app.post("/api/ai-chat")
async def chat(request: dict):
    msg = request.get("message", "")
    prompt = f"""You are 'Jump Trace', the autonomous response engine of the Jump Zero Trust Platform.
You are currently monitoring a Windows environment.
Your capabilities include surgical threat interruption, pattern of life enforcement, and automated triage.
Respond in a professional, authoritative, and concise manner like a Tier-3 SOC Analyst.
Use clear, direct language. Do not use markdown unless providing code or IP addresses.

Current Threat Score: {latest_metrics.get('anomaly_score', 0)}/100
Active Detections: {len(behavioral_counts)}
Trace Mode: {response_engine.mode.upper()}

User Query: {msg}"""
    response = ai_analyze_hybrid(prompt)
    return {"response": response}

@app.get("/autonomous-response-status")
@app.get("/api/autonomous-response-status")
def autonomous_response_status():
    pol_conf = 0
    try:
        pol_conf = round(pol_engine.device_profiles[SYSTEM_ID]['confidence'], 1) if SYSTEM_ID in pol_engine.device_profiles else 0
    except: pass
    return {
        'mode': response_engine.mode,
        'summary': response_engine.get_response_summary(),
        'pol_confidence': pol_conf,
        'active_threats_mitigated': len(response_engine.active_blocks)
    }

@app.get("/trace-network")
@app.get("/api/trace-network")
def trace_network_status():
    """Trace Network module: lateral movement, exfiltration, IoT compromise detection."""
    detections = []
    for conn in current_connections[:50]:  # Check most recent connections
        lm = trace_net.detect_lateral_movement({
            'device_id': SYSTEM_ID,
            'remote_ip': conn.get('remote_ip', ''),
            'remote_port': conn.get('remote_port', 0),
            'process': conn.get('process', ''),
            'bytes_sent': 0,
            'bytes_recv': 0,
            'timestamp': datetime.now()
        })
        if lm.get('detected'):
            detections.append({
                'type': 'Lateral Movement',
                'technique': lm.get('technique'),
                'mitre_id': lm.get('mitre_id'),
                'confidence': lm.get('confidence'),
                'recommended_action': lm.get('recommended_action'),
                'connection': conn
            })

        exfil = trace_net.detect_data_exfiltration({
            'device_id': SYSTEM_ID,
            'remote_ip': conn.get('remote_ip', ''),
            'remote_port': conn.get('remote_port', 0),
            'process': conn.get('process', ''),
            'bytes_sent': latest_metrics.get('bytes_sent', 0) * 1024,
            'bytes_recv': 0,
            'timestamp': datetime.now()
        })
        if exfil.get('detected'):
            detections.append({
                'type': 'Data Exfiltration',
                'technique': exfil.get('technique'),
                'mitre_id': exfil.get('mitre_id'),
                'confidence': exfil.get('confidence'),
                'recommended_action': exfil.get('recommended_action'),
                'connection': conn
            })

    # Port scanning detection
    pscan = trace_net.detect_port_scan(SYSTEM_ID, current_connections[:100])
    if pscan.get('detected'):
        detections.append({
            'type': 'Port Scanning',
            'technique': pscan.get('technique'),
            'mitre_id': pscan.get('mitre_id'),
            'confidence': pscan.get('confidence'),
            'recommended_action': pscan.get('recommended_action'),
            'detail': f"Scanning {pscan.get('port_count')} unique ports"
        })

    return {
        'detections': detections,
        'detection_count': len(detections),
        'connections_scanned': min(50, len(current_connections)),
        'response_mode': response_engine.mode,
        'status': 'active'
    }

@app.get("/trace-saas")
@app.get("/api/trace-saas")
def trace_saas_status():
    """Trace SaaS module: analyzes cloud app events across the entire system."""
    # 1. Individual connection analysis
    detections = []
    for conn in current_connections[:50]:
        res = trace_saas.analyze_network_connection(conn)
        if res and res.get('is_compromised'):
            detections.append({
                'app': res.get('app', 'Cloud App'),
                'type': res.get('technique', 'Credential Compromise'),
                'mitre_id': res.get('mitre_id'),
                'risk_score': res.get('risk_score'),
                'anomalies': res.get('anomalies'),
                'connection': conn
            })
            
    # 2. System-wide audit (New: Comprehensive Scan)
    system_audit = trace_saas.scan_system_for_saas_activity(process_stats, current_connections)
            
    return {
        'status': 'active',
        'audit': system_audit,
        'compromised_credentials_detected': len(detections),
        'detections': detections,
        'note': 'Enterprise-wide SaaS monitoring active'
    }

@app.get("/trace-email")
@app.get("/api/trace-email")
def trace_email_status():
    """Trace Email module: analyzes email events from network telemetry using heuristics."""
    detections = []
    for conn in current_connections[:50]:
        res = trace_email.analyze_network_connection(conn)
        if res and res.get('is_threat'):
            detections.append({
                'type': 'Email Threat',
                'mitre_id': res.get('mitre_id'),
                'risk_score': res.get('risk_score'),
                'threats': res.get('threats'),
                'connection': conn
            })
            
    # System-wide audit (New: Comprehensive Scan)
    system_audit = trace_email.scan_system_for_email_activity(process_stats, current_connections)
            
    return {
        'status': 'active',
        'audit': system_audit,
        'email_threats_detected': len(detections),
        'detections': detections,
        'note': 'Dynamic email analysis active'
    }

# Serve Dashboard if built (Production Mode)
dist_paths = [
    os.path.join(os.getcwd(), "dist"),
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "dist"),
    os.path.join(os.path.dirname(sys.executable), "dist") if getattr(sys, 'frozen', False) else None
]

for dp in dist_paths:
    if dp and os.path.exists(dp):
        from fastapi.staticfiles import StaticFiles
        app.mount("/", StaticFiles(directory=dp, html=True), name="dashboard")
        logging.info(f"Serving dashboard from: {dp}")
        break
else:
    logging.warning("Dashboard 'dist' folder not found in any standard location.")

def collector_thread():
    global current_connections, latest_metrics, learning_complete, total_connections_seen, process_stats
    last_io = psutil.net_io_counters()
    sample_count = 0
    
    while True:
        try:
            time.sleep(POLL_INTERVAL)
            sample_count += 1
            now = time.time()
            
            # Network metrics
            io = psutil.net_io_counters()
            sent = (io.bytes_sent - last_io.bytes_sent) / 1024
            recv = (io.bytes_recv - last_io.bytes_recv) / 1024
            last_io = io
            
            # Connections
            conns = psutil.net_connections(kind='inet')
            parsed = []
            
            # Reset current process connection counts
            for p in process_stats:
                process_stats[p]["connection_count"] = 0
                process_stats[p]["active_ports"] = []
                
            for c in conns:
                if c.status == 'LISTEN': continue
                proc = "unknown"
                try: proc = psutil.Process(c.pid).name().lower().replace('.exe', '')
                except: pass
                
                remote_ip = c.raddr.ip if c.raddr else ""
                remote_port = c.raddr.port if c.raddr else 0
                
                # Connection Duration
                fp = (remote_ip, remote_port)
                if fp not in connection_start_times: connection_start_times[fp] = now
                duration = int(now - connection_start_times[fp])
                
                # Process Stats
                if proc not in process_stats:
                    process_stats[proc] = {"pid": c.pid, "connection_count": 0, "bytes_sent": 0, "bytes_recv": 0, "active_ports": [], "trust_score": 100}
                
                process_stats[proc]["connection_count"] += 1
                if remote_port and remote_port not in process_stats[proc]["active_ports"]:
                    process_stats[proc]["active_ports"].append(remote_port)
                
                conn_data = {
                    "process": proc,
                    "remote_ip": remote_ip,
                    "remote_port": remote_port,
                    "status": c.status,
                    "duration": duration,
                    "pid": c.pid
                }
                conn_data["trust_score"] = calculate_connection_trust_balanced(conn_data, 0)
                conn_data["trust_level"] = "trusted" if conn_data["trust_score"] > 80 else "caution" if conn_data["trust_score"] > 50 else "suspicious"
                            # --- Advanced TRACE Intelligence ---
                net_threat = trace_net.detect_lateral_movement(conn_data)
                exfil_threat = trace_net.detect_data_exfiltration(conn_data)
                
                # --- Advanced POL & Trace Autonomous Response ---
                pol_data = {
                    'device_id': SYSTEM_ID,
                    'process': proc,
                    'remote_ip': remote_ip,
                    'remote_port': remote_port,
                    'bytes_sent': 0, # Placeholder
                    'bytes_recv': 0, # Placeholder
                    'timestamp': datetime.now()
                }
                pol_engine.ingest_connection(pol_data)
                
                anomaly = pol_engine.detect_behavioral_anomaly(pol_data)
                
                # Merge intelligence for Trace decision
                highest_threat_score = anomaly['anomaly_score']
                behavior_summary = anomaly['explanation']
                
                if net_threat['detected']:
                    highest_threat_score = max(highest_threat_score, net_threat['confidence'])
                    behavior_summary = net_threat['description']
                elif exfil_threat['detected']:
                    highest_threat_score = max(highest_threat_score, exfil_threat['confidence'])
                    behavior_summary = f"Possible Data Exfiltration ({exfil_threat['data_volume']})"

                if highest_threat_score > 40:
                    trace_decision = response_engine.enforce_trace_response({
                        'anomaly_score': highest_threat_score,
                        'confidence': anomaly['confidence'],
                        'process': proc,
                        'pid': c.pid,
                        'remote_ip': remote_ip,
                        'remote_port': remote_port,
                        'behavior': behavior_summary
                    })
                    
                    if trace_decision['action'] != 'monitor':
                        # Sync with Strategic Response Center
                        src_center.send_alert_to_siem({
                            'timestamp': datetime.now().isoformat(),
                            'severity': trace_decision.get('urgency', 'medium'),
                            'title': f"Trace Autonomous Action: {trace_decision['action']}",
                            'details': trace_decision['reason'],
                            'mitre_technique': net_threat.get('mitre_id', 'T1071')
                        })
                        
                        # Log high-severity events to Supabase
                        if highest_threat_score > 70:
                            add_alert_balanced({
                                'title': f"Trace: {trace_decision['action']}",
                                'detail': trace_decision['reason'],
                                'score': int(highest_threat_score)
                            })

                parsed.append(conn_data)
            
            # Cleanup old start times
            current_fps = {(c['remote_ip'], c['remote_port']) for c in parsed}
            for fp in list(connection_start_times.keys()):
                if fp not in current_fps: del connection_start_times[fp]
    
            current_connections = parsed
            total_connections_seen += len(parsed)
            
            # Metrics Snapshot
            metrics = {
                "bytes_sent": sent,
                "bytes_recv": recv,
                "connection_count": len(parsed),
                "cpu_percent": psutil.cpu_percent(),
                "memory_percent": psutil.virtual_memory().percent,
                "timestamp": time.strftime("%H:%M:%S")
            }
            
            # Baseline Learning
            baseline_samples.append(metrics)
            if len(baseline_samples) >= 10:
                for m in ['bytes_sent', 'bytes_recv', 'connection_count']:
                    vals = [s[m] for s in baseline_samples]
                    baseline_metrics[m]['mean'] = round(statistics.mean(vals), 2)
                    baseline_metrics[m]['stdev'] = round(statistics.stdev(vals) if len(vals) > 1 else 0, 2)
                
                if len(baseline_samples) >= BASELINE_SIZE:
                    learning_complete = True
                    engine.learning_complete = True
                    
            # Scoring
            val_sent = metrics.get('bytes_sent', 0)
            mean_sent = baseline_metrics['bytes_sent']['mean']
            stdev_sent = baseline_metrics['bytes_sent']['stdev'] or 1
            metrics['upload_z'] = abs((val_sent - mean_sent) / stdev_sent)
    
            score, reasons = calculate_threat_score_balanced(metrics, baseline_metrics, parsed)
            metrics['anomaly_score'] = score
            metrics['anomaly_reasons'] = reasons
            
            latest_metrics = metrics
            history_metrics.append(metrics)
            threat_score_history.append(score)
            
            zt_score, _ = calculate_zt_score_balanced(parsed, metrics['cpu_percent'], metrics['memory_percent'], metrics['upload_z'], score)
            zt_score_history.append(zt_score)
            
            # Behavioral Check (Simpler version for v4)
            if len(parsed) > 50 and metrics['anomaly_score'] > 70:
                trigger_alert("Network Flood Detected", f"Active connections spiked to {len(parsed)}", "High", 75, alert_type="conn_flood")
    
            # Periodic DB Sync & AI Learning
            if sample_count % 60 == 0:
                logging.info(f"Syncing telemetry for system {SYSTEM_ID}...")
                save_baseline_to_db()
                ai_analyze_baseline_convergence(baseline_metrics, SYSTEM_ID, sample_count)
                ai_learn_from_connections(parsed, SYSTEM_ID)
        except Exception as e:
            logging.error(f"Error in collector thread: {e}")
            logging.error(traceback.format_exc())
            time.sleep(POLL_INTERVAL)

def save_baseline_to_db():
    for metric, data in baseline_metrics.items():
        sync_baseline(SYSTEM_ID, metric, data)

def create_alert_with_db(alert_data):
    alerts.appendleft(alert_data)
    save_alert(SYSTEM_ID, alert_data)

def shutdown_handler():
    avg_threat = statistics.mean(threat_score_history) if threat_score_history else 0
    avg_zt = statistics.mean(zt_score_history) if zt_score_history else 0
    end_session(SESSION_ID, avg_threat, avg_zt, len(alerts), total_connections_seen)

def run_agent():
    global SYSTEM_ID
    if not GROQ_API_KEY and not CEREBRAS_API_KEY:
        print("[!] WARNING: No API keys found. Create a .env file with your keys.")
        logging.warning("No API keys found in environment.")

    try:
        print(f"[*] Initializing Jump Core...")
        # Attempt cloud sync
        SYSTEM_ID = get_or_create_system(SYSTEM_INFO['hostname'], SYSTEM_INFO)
        
        if not SYSTEM_ID:
            print("[!] Cloud sync failed. Switching to LOCAL DEFENSE MODE.")
            logging.warning("Cloud sync failed. Running in Local Mode.")
            SYSTEM_ID = "LOCAL_AGENT_001"
        else:
            print(f"[+] Cloud synchronization successful (ID: {SYSTEM_ID})")
            
        # AI test & collector start
        print("[*] Testing AI Connectivity...")
        test_ai_connectivity()
        
        print("[*] Starting Neural Collector thread...")
        threading.Thread(target=collector_thread, daemon=True).start()
        
        logging.info(f"Jump Agent v4 started. ID: {SYSTEM_ID}")
        print(f"[*] Jump Agent v4 started. Serving Dashboard at http://127.0.0.1:8000")
        print("[*] Press Ctrl+C to stop manually.")
        
        try:
            print("[*] Launching Uvicorn server on port 8000...")
            logging.info("Starting Uvicorn...")
            # Use log_config=None to avoid "Unable to configure formatter 'default'" errors
            uvicorn.run(app, host="127.0.0.1", port=8000, log_level="warning", log_config=None)
            logging.info("Uvicorn stopped normally.")
        except Exception as e:
            logging.error(f"Uvicorn error: {e}")
            print(f"[!] Server Error: {e}")
            raise
    except Exception as e:
        # Emergency write to a local file if logging failed
        try:
            with open(os.path.join(DATA_DIR, "emergency_crash.txt"), "w") as f:
                f.write(f"CRASH AT {datetime.now()}\n")
                f.write(traceback.format_exc())
        except:
            pass
        logging.fatal(f"Unhandled exception in main: {e}")
        logging.fatal(traceback.format_exc())
        print(f"[FATAL] Agent crashed: {e}")
        time.sleep(10) # Give user time to see the error

# Startup
if __name__ == "__main__":
    run_agent()
