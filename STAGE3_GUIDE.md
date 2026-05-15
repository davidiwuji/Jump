# Jump AI - Stage 3 Guide

Welcome to Stage 3 of the Jump AI system. This stage upgrades the threat intelligence platform into a comprehensive **Zero Trust Policy Engine** mapped directly to the NIST 800-207 framework.

This guide explains the architecture, configuration, and academic references necessary for operation and reporting.

---

## 1. Zero Trust Architecture Overview

Jump AI now evaluates every active network connection and process against a continuous, real-time trust assessment model. Rather than relying solely on a perimeter defense (which is ineffective against insider threats or lateral movement), the agent assumes the network is already compromised and demands continuous verification.

### NIST 800-207 Mapping

The system evaluates trust across five distinct pillars inspired by the NIST 800-207 standard. The overall Zero Trust Compliance score (0-100) is a weighted average of these pillars:

1. **Identity (25% Weight)**
   - **Checks:** Verifies if the process originating the connection is authenticated and trusted.
   - **Implementation:** Checks active processes against the `SAFE_PROCESSES` baseline. Unknown or unsigned processes degrade the score.
2. **Device (20% Weight)**
   - **Checks:** Ensures the endpoint itself is healthy and operating within normal bounds.
   - **Implementation:** Monitors CPU and RAM usage. Assesses if the AI baseline learning is complete and whether system-wide metrics (Z-score anomaly) indicate a device-level compromise.
3. **Network (25% Weight)**
   - **Checks:** Enforces network segmentation and micro-perimeters.
   - **Implementation:** Aggregates individual connection trust scores. Penalizes the presence of external connections and the usage of suspicious ports (e.g., 4444, 3389).
4. **Application (20% Weight)**
   - **Checks:** Evaluates application behavior for unexpected activity.
   - **Implementation:** Tracks "process anomalies" (trusted processes doing untrusted things) and enforces strict port compliance (prioritizing 80, 443, 53, 22).
5. **Data (10% Weight)**
   - **Checks:** Monitors for data exfiltration patterns.
   - **Implementation:** Penalizes sudden upload spikes (Z-score upload anomalies) and flags excessively long-lived connections that may indicate data staging or leaks.

---

## 2. Policy Configuration (`zero_trust_config.json`)

Jump AI uses an external JSON configuration file to define active security policies. The policy engine continuously evaluates the network state against these policies and flags violations in real-time.

### Default Policies:

- **ZT-001 (High):** Untrusted process external connections are restricted.
- **ZT-002 (Critical):** Usage of suspicious ports known for malware/backdoors is forbidden.
- **ZT-003 (Medium):** Sustained Z-score anomalies (exceeding 70 for 2+ samples) represent a baseline deviation threshold violation.
- **ZT-004 (Medium):** External connections limit (default max 20 simultaneous connections).
- **ZT-005 (Critical):** Immediate block policy for connections interacting with High Abuse Score IPs (>75).

*Note: In Stage 3, policies are defined in `zero_trust_config.json`. To modify a policy, edit the file and restart the agent.*

---

## 3. AbuseIPDB Integration

To enhance our Zero Trust network pillar, Jump AI queries the AbuseIPDB threat intelligence API to determine the reputation of external IP addresses.

### Setup Instructions
1. Navigate to [AbuseIPDB](https://www.abuseipdb.com/) and create a free account.
2. Go to the **API** tab and generate an API Key.
3. Open `agent_v3.py` and replace `YOUR_API_KEY_HERE` in the `ABUSEIPDB_API_KEY` constant with your new key.

### Rate Limits & Caching
- **Free Tier Limit:** 1,000 requests per day.
- **Caching Mechanism:** To avoid exceeding this quota, Jump AI caches IP reputation results in memory for **24 hours**. 
- **Graceful Degradation:** If the API key is missing or the quota is exceeded, the system gracefully falls back to skipping the reputation check (IP Reputation will show as "–" or "Unknown").

---

## 4. MITRE ATT&CK Framework Reference

To provide actionable threat intelligence, Jump AI maps detected anomalies directly to the MITRE ATT&CK framework. This allows security analysts to understand the *Tactic* and *Technique* employed by an adversary.

**Current Mappings:**
- **T1046 (Network Service Discovery):** Mapped to detected Port Scans (Discovery).
- **T1499 (Endpoint Denial of Service):** Mapped to Connection Floods (Impact).
- **T1571 (Non-Standard Port):** Mapped to usage of known suspicious ports (Command and Control).
- **T1041 (Exfiltration Over C2 Channel):** Mapped to Upload Spikes (Exfiltration).
- **T1204 (User Execution):** Mapped to Unknown Process Execution (Execution).
- **T1071 (Application Layer Protocol):** Mapped to Threat Intel IP blocks (Command and Control).

The dashboard includes a coverage summary and links directly to the official MITRE ATT&CK matrix for further academic referencing.
