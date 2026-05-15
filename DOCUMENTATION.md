# Jump: Neural Defense Platform - Technical Documentation

## CHAPTER 3: SYSTEM ANALYSIS AND DESIGN

### 3.1 Methodology Adopted (Agile Development Lifecycle)
The **Jump** platform was developed using the **Agile Development Lifecycle**, specifically focusing on iterative sprints and rapid prototyping. This methodology was chosen to accommodate the evolving nature of cybersecurity threats and the need for continuous testing of AI models.
- **Sprint Cycles**: Development was divided into bi-weekly sprints focusing on core modules (Telemetry, AI Integration, and Dashboard).
- **Continuous Integration**: Each module was tested against live network traffic to ensure stability before proceeding to the next layer of the Zero Trust framework.
- **Feedback Loops**: Real-time telemetry data was used to refine the scoring algorithms, moving from overly strict heuristics to a balanced, statistical Z-score model.

#### 3.1.1 Problem Identification and Requirements Gathering
The primary problem identified was the **"Detection Gap"** in traditional antivirus and EDR (Endpoint Detection and Response) systems. Most existing tools rely on static signatures or fixed thresholds, which fail against polymorphic malware and insider threats.
**Requirements gathered included**:
- Real-time visibility into process-to-network mappings.
- Automated contextualization of alerts using Large Language Models (LLMs).
- A Zero Trust approach where every connection is treated as untrusted until verified by behavioral and reputation scoring.

---

### 3.2 Analysis of the Existing Manual/Static Systems
Traditional security models often rely on a "Hard Shell, Soft Interior" approach, focusing on perimeter defense while leaving the internal network exposed to lateral movement.

#### 3.2.1 Operational Flow of Current Security Models
1. **Ingress/Egress Filtering**: Firewalls block known bad ports at the gateway.
2. **Signature Matching**: Antivirus scans files against a database of known hashes.
3. **Static Alerting**: If a threshold is crossed (e.g., 50MB of data transfer), an alert is sent to a human analyst.
4. **Manual Response**: An administrator must manually investigate and block the offending process or IP.

#### 3.2.2 Weaknesses and Vulnerability Assessment
- **Static Nature**: Attackers can stay just below fixed thresholds (e.g., "Low and Slow" exfiltration).
- **Zero-Day Vulnerability**: Signature-based systems are blind to new, uncatalogued threats.
- **High False Positives**: Static rules often flag legitimate high-bandwidth tasks (like system updates) as threats.
- **Alert Fatigue**: Security teams are overwhelmed by thousands of low-context alerts.

---

### 3.3 Analysis of the Proposed AI-Powered Framework
**Jump** shifts the paradigm from reactive signature matching to proactive behavioral analysis.

#### 3.3.1 Logical Data Flow of the New Framework
1. **Telemetry Harvest**: The `Neural Collector` gathers raw data from `psutil` and network sockets.
2. **Scoring Engine**: Raw data is passed through the `ScoringEngine`, which evaluates Z-scores, port risk, and process reputation.
3. **AI Contextualization**: Anomalous data is sent to the **Groq/Cerebras Neural Bridge**, which maps the behavior to MITRE ATT&CK techniques.
4. **Policy Enforcement**: The `Autonomous Response Engine` checks the behavior against the `zero_trust_config.json`.
5. **Action & Persistence**: Threats are mitigated (e.g., port blocked) and the event is synced to **Supabase** for global intelligence.

#### 3.3.2 Advantages and Innovation of the Proposed Design
- **Self-Learning Baseline**: The system adapts to the user's unique behavior, reducing false positives.
- **Surgical Response**: Instead of killing a whole system, Jump can block a single suspicious socket.
- **Human-Readable Intelligence**: The AI Analyst explains *why* a threat was blocked in plain English, rather than raw log codes.

#### 3.3.3 Justification for AI-Native Architecture
AI is not just a feature in Jump; it is the core analytical layer. Modern threats move faster than human response times. AI-native architecture allows for:
- **Pattern Recognition**: Identifying complex multi-stage attacks (like Spear Phishing followed by Lateral Movement).
- **Scalable Triage**: The AI acts as a Tier-1 SOC analyst, filtering out noise so humans only see critical events.

---

### 3.4 Functional Requirements of the System
- **FR1**: Monitor all active TCP/UDP connections in real-time.
- **FR2**: Map every network connection to a specific parent process ID (PID).
- **FR3**: Calculate a Trust Score (0-100) for every interaction.
- **FR4**: Provide a multi-theme (Dark/Light) interactive dashboard.
- **FR5**: Automatically synchronize threat data to a cloud-native database (Supabase).
- **FR6**: Enable a natural language interface for security querying.

---

### 3.5 Use Case Modeling for Administrators and End-Users
- **End-User**:
    - **Monitor Health**: View the real-time "Anomaly Score" and "Zero Trust Maturity".
    - **Ask AI**: Query the assistant about specific ports or game requirements.
- **Administrator**:
    - **Policy Configuration**: Modify `zero_trust_config.json` to adjust sensitivity.
    - **Audit Trail**: Access historical logs in the "Trace" tab to investigate past blocks.
    - **Global Intelligence**: Use the Supabase dashboard to monitor multiple Jump nodes from a single interface.

---

### 3.6 Data Requirements and Privacy Standards
- **Telemetry Data**: Stored locally in a rolling memory buffer and synced to Supabase.
- **PII Protection**: User hostnames and IPs are encrypted or masked where necessary to comply with privacy standards.
- **Zero Trust Logs**: All trust score calculations are logged to `agent_debug.log` for transparency.
- **Supabase Integration**: Uses SSL/TLS for all data in transit to the cloud database.

---

### 3.7 High-Level System Architecture
The system follows a **Modular Micro-Agent Architecture**:

```mermaid
graph TD
    A[End User / Admin] -->|UI Interaction| B[React Dashboard]
    B <-->|FastAPI| C[Jump Agent Core]
    C -->|Neural Bridge| D[AI Models: Groq/Cerebras]
    C -->|Telemetry| E[System Kernel / Sockets]
    C <-->|Sync| F[Supabase Cloud DB]
    C -->|Policy| G[Zero Trust JSON Config]
    C -->|Log Analysis| H[MITRE ATT&CK Engine]
```

This architecture ensures that if the AI connection is lost, the **Local Defense Mode** remains active using the hard-coded Zero Trust policies.
