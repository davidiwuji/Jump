"""
Jump AI - Database Manager
Handles all PostgreSQL operations with connection pooling
"""

import psycopg2
from psycopg2 import pool
from contextlib import contextmanager
import json
from datetime import datetime

# Database configuration
DB_CONFIG = {
    "host": "localhost",
    "port": 5432,
    "database": "jump",
    "user": "jump_user",
    "password": "YOUR_SECURE_PASSWORD"  # Change this!
}

# Connection pool (reuse connections)
connection_pool = None

def init_db_pool():
    """Initialize connection pool on startup"""
    global connection_pool
    try:
        connection_pool = psycopg2.pool.SimpleConnectionPool(
            1, 10,  # min and max connections
            **DB_CONFIG
        )
        print("[DB] Connection pool created")
        return True
    except Exception as e:
        print(f"[DB] Pool creation failed: {e}")
        return False

@contextmanager
def get_db_connection():
    """Context manager for database connections"""
    conn = connection_pool.getconn()
    try:
        yield conn
        conn.commit()
    except Exception as e:
        conn.rollback()
        raise e
    finally:
        connection_pool.putconn(conn)

# ============================================================================
# SYSTEM PROFILE MANAGEMENT
# ============================================================================

def get_or_create_system(hostname, system_info):
    """Get existing system ID or create new profile"""
    with get_db_connection() as conn:
        cur = conn.cursor()
        
        # Try to get existing
        cur.execute("SELECT id FROM system_profiles WHERE hostname = %s", (hostname,))
        result = cur.fetchone()
        
        if result:
            # Update last_seen
            cur.execute(
                "UPDATE system_profiles SET last_seen = NOW(), total_sessions = total_sessions + 1 WHERE id = %s",
                (result[0],)
            )
            return result[0]
        else:
            # Create new
            cur.execute("""
                INSERT INTO system_profiles (hostname, os_type, cpu_info, ram_gb, gpu_info)
                VALUES (%s, %s, %s, %s, %s)
                RETURNING id
            """, (
                hostname,
                system_info.get('platform'),
                system_info.get('processor'),
                system_info.get('ram_total_gb'),
                system_info.get('gpu')
            ))
            return cur.fetchone()[0]

# ============================================================================
# BASELINE MANAGEMENT
# ============================================================================

def save_baseline(system_id, metric_name, mean, stddev, sample_count, confidence):
    """Save or update baseline for a metric"""
    with get_db_connection() as conn:
        cur = conn.cursor()
        cur.execute("""
            INSERT INTO baselines (system_id, metric_name, mean_value, stddev_value, sample_count, confidence_score)
            VALUES (%s, %s, %s, %s, %s, %s)
            ON CONFLICT (system_id, metric_name) 
            DO UPDATE SET 
                mean_value = EXCLUDED.mean_value,
                stddev_value = EXCLUDED.stddev_value,
                sample_count = EXCLUDED.sample_count,
                confidence_score = EXCLUDED.confidence_score,
                last_updated = NOW()
        """, (system_id, metric_name, mean, stddev, sample_count, confidence))

def load_baselines(system_id):
    """Load all baselines for a system"""
    with get_db_connection() as conn:
        cur = conn.cursor()
        cur.execute("""
            SELECT metric_name, mean_value, stddev_value, sample_count, confidence_score
            FROM baselines
            WHERE system_id = %s
        """, (system_id,))
        
        baselines = {}
        for row in cur.fetchall():
            baselines[row[0]] = {
                'mean': float(row[1]),
                'stdev': float(row[2]),
                'samples': row[3],
                'confidence': float(row[4])
            }
        return baselines

# ============================================================================
# ALERT MANAGEMENT
# ============================================================================

def save_alert(system_id, alert_data):
    """Save an alert to database"""
    with get_db_connection() as conn:
        cur = conn.cursor()
        cur.execute("""
            INSERT INTO alerts 
            (system_id, alert_type, severity, score, title, detail, source_ip, 
             dest_port, process_name, recommended_action, ai_analysis, mitre_technique)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            RETURNING id
        """, (
            system_id,
            alert_data.get('type'),
            alert_data.get('severity'),
            alert_data.get('score'),
            alert_data.get('title'),
            alert_data.get('detail'),
            alert_data.get('source_ip'),
            alert_data.get('dest_port'),
            alert_data.get('process'),
            alert_data.get('recommended_action'),
            json.dumps(alert_data.get('ai_analysis')) if alert_data.get('ai_analysis') else None,
            alert_data.get('mitre_technique')
        ))
        return cur.fetchone()[0]

def get_recent_alerts(system_id, limit=50):
    """Get recent alerts for a system"""
    with get_db_connection() as conn:
        cur = conn.cursor()
        cur.execute("""
            SELECT id, timestamp, alert_type, severity, score, title, detail, 
                   source_ip, dest_port, process_name, ai_analysis, mitre_technique
            FROM alerts
            WHERE system_id = %s
            ORDER BY timestamp DESC
            LIMIT %s
        """, (system_id, limit))
        
        alerts = []
        for row in cur.fetchall():
            alerts.append({
                'id': row[0],
                'timestamp': row[1].strftime('%Y-%m-%d %H:%M:%S'),
                'type': row[2],
                'severity': row[3],
                'score': row[4],
                'title': row[5],
                'detail': row[6],
                'source_ip': row[7],
                'dest_port': row[8],
                'process': row[9],
                'ai_analysis': json.loads(row[10]) if row[10] else None,
                'mitre_technique': row[11]
            })
        return alerts

# ============================================================================
# AI INSIGHTS MANAGEMENT
# ============================================================================

def save_ai_insight(system_id, insight_type, insight_text, confidence, metadata=None):
    """Save an AI-generated insight"""
    with get_db_connection() as conn:
        cur = conn.cursor()
        cur.execute("""
            INSERT INTO ai_insights (system_id, insight_type, insight_text, confidence, metadata, relevance_score)
            VALUES (%s, %s, %s, %s, %s, %s)
        """, (
            system_id,
            insight_type,
            insight_text,
            confidence,
            json.dumps(metadata) if metadata else None,
            100.0  # Starts at 100, decays over time
        ))

def get_relevant_insights(system_id, limit=10):
    """Get most relevant AI insights for context"""
    with get_db_connection() as conn:
        cur = conn.cursor()
        cur.execute("""
            SELECT insight_type, insight_text, confidence, created_at
            FROM ai_insights
            WHERE system_id = %s AND relevance_score > 50
            ORDER BY relevance_score DESC, created_at DESC
            LIMIT %s
        """, (system_id, limit))
        
        insights = []
        for row in cur.fetchall():
            insights.append({
                'type': row[0],
                'text': row[1],
                'confidence': float(row[2]),
                'age_days': (datetime.now() - row[3]).days
            })
        return insights

# ============================================================================
# NETWORK PATTERN LEARNING
# ============================================================================

def save_network_pattern(system_id, pattern_type, pattern_data, confidence, sample_count):
    """Save a learned network pattern"""
    with get_db_connection() as conn:
        cur = conn.cursor()
        cur.execute("""
            INSERT INTO network_patterns (system_id, pattern_type, pattern_data, confidence, learned_from_samples)
            VALUES (%s, %s, %s, %s, %s)
            ON CONFLICT (system_id, pattern_type)
            DO UPDATE SET
                pattern_data = EXCLUDED.pattern_data,
                confidence = EXCLUDED.confidence,
                learned_from_samples = EXCLUDED.learned_from_samples,
                last_updated = NOW()
        """, (system_id, pattern_type, json.dumps(pattern_data), confidence, sample_count))

def get_network_patterns(system_id):
    """Load learned patterns"""
    with get_db_connection() as conn:
        cur = conn.cursor()
        cur.execute("""
            SELECT pattern_type, pattern_data, confidence
            FROM network_patterns
            WHERE system_id = %s
        """, (system_id,))
        
        patterns = {}
        for row in cur.fetchall():
            patterns[row[0]] = {
                'data': json.loads(row[1]),
                'confidence': float(row[2])
            }
        return patterns

# ============================================================================
# SESSION TRACKING
# ============================================================================

def start_session(system_id):
    """Create a new session record"""
    with get_db_connection() as conn:
        cur = conn.cursor()
        cur.execute("""
            INSERT INTO sessions (system_id)
            VALUES (%s)
            RETURNING id
        """, (system_id,))
        return cur.fetchone()[0]

def end_session(session_id, avg_threat, avg_zt, total_alerts, total_conns):
    """Close a session with summary stats"""
    with get_db_connection() as conn:
        cur = conn.cursor()
        cur.execute("""
            UPDATE sessions
            SET end_time = NOW(),
                avg_threat_score = %s,
                avg_zt_score = %s,
                total_alerts = %s,
                total_connections = %s
            WHERE id = %s
        """, (avg_threat, avg_zt, total_alerts, total_conns, session_id))

# ============================================================================
# ANALYTICS & CROSS-SYSTEM LEARNING
# ============================================================================

def get_global_threat_stats():
    """Get threat statistics across ALL systems (for comparison)"""
    with get_db_connection() as conn:
        cur = conn.cursor()
        
        # Average threat levels globally
        cur.execute("""
            SELECT 
                AVG(avg_threat_score) as global_avg_threat,
                AVG(avg_zt_score) as global_avg_zt,
                COUNT(DISTINCT system_id) as total_systems
            FROM sessions
            WHERE end_time IS NOT NULL
        """)
        
        row = cur.fetchone()
        return {
            'global_avg_threat': float(row[0]) if row[0] else 0,
            'global_avg_zt': float(row[1]) if row[1] else 0,
            'total_systems_monitored': row[2]
        }
