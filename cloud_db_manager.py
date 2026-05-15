"""
Jump - Cloud Database Manager (Supabase)
Handles multi-system telemetry and threat intelligence sync
"""

import os
import json
from datetime import datetime
from supabase import create_client, Client

# Supabase Credentials
# Priority: .env > Hardcoded Fallback
SUPABASE_URL = os.getenv("SUPABASE_URL", "https://ccnvvhgahjdmqsyxuyjq.supabase.co")
SUPABASE_KEY = os.getenv("SUPABASE_KEY", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImNjbnZ2aGdhaGpkbXFzeXh1eWpxIiwicm9sZSI6InNlcnZpY2Vfcm9sZSIsImlhdCI6MTc3ODE2NDI4MywiZXhwIjoyMDkzNzQwMjgzfQ.EkvRzo4c9Jnn23qy5qOuZrO4-K57KCliS9sbira1fNU")

supabase: Client = None

try:
    if SUPABASE_URL and SUPABASE_KEY:
        supabase = create_client(SUPABASE_URL, SUPABASE_KEY)
except Exception as e:
    print(f"[!] Supabase Initialization Error: {e}")

# ============================================================================
# SYSTEM PROFILE MANAGEMENT
# ============================================================================

def get_or_create_system(hostname, system_info):
    """Get existing system ID or create new profile in Supabase"""
    if not supabase: return None
    try:
        # Check for existing system
        response = supabase.table("system_profiles").select("id").eq("hostname", hostname).execute()
        
        if response.data:
            system_id = response.data[0]['id']
            # Update last_seen
            supabase.table("system_profiles").update({
                "last_seen": datetime.now().isoformat(),
                "total_sessions": 1 # This should be incremented, but Supabase doesn't have a simple increment in REST without RPC
            }).eq("id", system_id).execute()
            return system_id
        else:
            # Create new
            new_sys = {
                "hostname": hostname,
                "os_type": system_info.get('platform'),
                "cpu_info": system_info.get('processor'),
                "ram_gb": system_info.get('ram_total_gb'),
                "gpu_info": system_info.get('gpu'),
                "first_seen": datetime.now().isoformat(),
                "last_seen": datetime.now().isoformat()
            }
            res = supabase.table("system_profiles").insert(new_sys).execute()
            return res.data[0]['id']
    except Exception as e:
        error_msg = str(e)
        if "PGRST205" in error_msg or "system_profiles" in error_msg:
            print(f"[Supabase] FATAL: Table 'system_profiles' not found. "
                  "Please run the SQL schema from 'database_schema.sql' in your Supabase SQL Editor.")
        else:
            print(f"[Supabase] Error in get_or_create_system: {e}")
        return None

# ============================================================================
# ALERT SYNC
# ============================================================================

def save_alert(system_id, alert_data):
    """Sync an alert to Supabase cloud"""
    if not system_id or not supabase: return
    
    try:
        cloud_alert = {
            "system_id": system_id,
            "timestamp": datetime.now().isoformat(),
            "alert_type": alert_data.get('type'),
            "severity": alert_data.get('severity'),
            "score": alert_data.get('score'),
            "title": alert_data.get('title'),
            "detail": alert_data.get('detail'),
            "source_ip": alert_data.get('source_ip'),
            "dest_port": alert_data.get('dest_port'),
            "process_name": alert_data.get('process'),
            "recommended_action": alert_data.get('recommended_action'),
            "ai_analysis": alert_data.get('ai_analysis'),
            "mitre_technique": alert_data.get('mitre_technique')
        }
        supabase.table("alerts").insert(cloud_alert).execute()
    except Exception as e:
        print(f"[Supabase] Alert sync failed: {e}")

# ============================================================================
# GLOBAL INTELLIGENCE (Cross-System Learning)
# ============================================================================

def get_global_stats():
    """Fetch aggregated threat stats from ALL systems"""
    if not supabase: return {"error": "Cloud disabled"}
    try:
        # Get count of systems
        sys_resp = supabase.table("system_profiles").select("count", count="exact").execute()
        
        # Get recent average threat score from alerts
        alert_resp = supabase.table("alerts").select("score").limit(100).execute()
        
        scores = [a['score'] for a in alert_resp.data] if alert_resp.data else [0]
        avg_score = sum(scores) / len(scores) if scores else 0
        
        return {
            "total_systems_monitored": sys_resp.count or 0,
            "global_avg_threat": round(avg_score, 2),
            "threat_trend": "stable" if avg_score < 40 else "elevated"
        }
    except Exception as e:
        print(f"[Supabase] Global stats fetch failed: {e}")
        return {"error": str(e)}

# ============================================================================
# BASELINE & PATTERN SYNC
# ============================================================================

def sync_baseline(system_id, metric_name, data):
    """Upload learned baseline to cloud for global comparison"""
    if not system_id or not supabase: return
    
    try:
        supabase.table("baselines").upsert({
            "system_id": system_id,
            "metric_name": metric_name,
            "mean_value": data['mean'],
            "stddev_value": data['stdev'],
            "sample_count": data.get('samples', 0),
            "last_updated": datetime.now().isoformat()
        }, on_conflict="system_id,metric_name").execute()
    except Exception as e:
        print(f"[Supabase] Baseline sync failed: {e}")
