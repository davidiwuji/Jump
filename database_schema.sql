-- Jump Database Schema
-- PostgreSQL 14+

-- System profiles table
CREATE TABLE IF NOT EXISTS system_profiles (
    id SERIAL PRIMARY KEY,
    hostname VARCHAR(255) UNIQUE NOT NULL,
    first_seen TIMESTAMP DEFAULT NOW(),
    last_seen TIMESTAMP DEFAULT NOW(),
    os_type VARCHAR(50),
    cpu_info TEXT,
    ram_gb DECIMAL(6,2),
    gpu_info TEXT,
    total_sessions INTEGER DEFAULT 1
);

-- Baseline data table (stores learned normal behavior per system)
CREATE TABLE IF NOT EXISTS baselines (
    id SERIAL PRIMARY KEY,
    system_id INTEGER REFERENCES system_profiles(id) ON DELETE CASCADE,
    metric_name VARCHAR(50) NOT NULL,
    mean_value DECIMAL(12,2),
    stddev_value DECIMAL(12,2),
    sample_count INTEGER,
    last_updated TIMESTAMP DEFAULT NOW(),
    confidence_score DECIMAL(5,2), -- 0-100, how confident is this baseline
    UNIQUE(system_id, metric_name)
);

-- Alerts history (persistent across sessions)
CREATE TABLE IF NOT EXISTS alerts (
    id SERIAL PRIMARY KEY,
    system_id INTEGER REFERENCES system_profiles(id) ON DELETE CASCADE,
    timestamp TIMESTAMP DEFAULT NOW(),
    alert_type VARCHAR(50),
    severity VARCHAR(20),
    score INTEGER,
    title TEXT,
    detail TEXT,
    source_ip VARCHAR(45),
    dest_port INTEGER,
    process_name VARCHAR(255),
    recommended_action TEXT,
    ai_analysis JSONB, -- Store full AI analysis
    mitre_technique VARCHAR(20),
    resolved BOOLEAN DEFAULT FALSE
);

-- Network patterns (AI-learned behaviors)
CREATE TABLE IF NOT EXISTS network_patterns (
    id SERIAL PRIMARY KEY,
    system_id INTEGER REFERENCES system_profiles(id) ON DELETE CASCADE,
    pattern_type VARCHAR(50), -- e.g., 'normal_upload', 'typical_processes', 'common_ports'
    pattern_data JSONB, -- Flexible JSON storage
    confidence DECIMAL(5,2),
    learned_from_samples INTEGER,
    first_detected TIMESTAMP DEFAULT NOW(),
    last_updated TIMESTAMP DEFAULT NOW()
);

-- AI insights (stored knowledge)
CREATE TABLE IF NOT EXISTS ai_insights (
    id SERIAL PRIMARY KEY,
    system_id INTEGER REFERENCES system_profiles(id) ON DELETE CASCADE,
    insight_type VARCHAR(50), -- e.g., 'threat_pattern', 'anomaly_explanation', 'behavioral_norm'
    insight_text TEXT,
    confidence DECIMAL(5,2),
    created_at TIMESTAMP DEFAULT NOW(),
    relevance_score DECIMAL(5,2), -- How relevant is this insight now (decays over time)
    metadata JSONB
);

-- Connection history (for pattern analysis)
CREATE TABLE IF NOT EXISTS connection_logs (
    id SERIAL PRIMARY KEY,
    system_id INTEGER REFERENCES system_profiles(id) ON DELETE CASCADE,
    timestamp TIMESTAMP DEFAULT NOW(),
    local_port INTEGER,
    remote_ip VARCHAR(45),
    remote_port INTEGER,
    process_name VARCHAR(255),
    connection_status VARCHAR(20),
    duration_seconds INTEGER,
    trust_score INTEGER,
    flagged BOOLEAN DEFAULT FALSE
);

-- Session metadata
CREATE TABLE IF NOT EXISTS sessions (
    id SERIAL PRIMARY KEY,
    system_id INTEGER REFERENCES system_profiles(id) ON DELETE CASCADE,
    start_time TIMESTAMP DEFAULT NOW(),
    end_time TIMESTAMP,
    avg_threat_score DECIMAL(5,2),
    avg_zt_score DECIMAL(5,2),
    total_alerts INTEGER,
    total_connections INTEGER
);

-- Indexes for performance
CREATE INDEX idx_alerts_system_time ON alerts(system_id, timestamp DESC);
CREATE INDEX idx_connections_system_time ON connection_logs(system_id, timestamp DESC);
CREATE INDEX idx_baselines_system ON baselines(system_id);
CREATE INDEX idx_patterns_system ON network_patterns(system_id);
