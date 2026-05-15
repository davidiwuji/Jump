# CHAPTER 4: SYSTEM DESIGN AND IMPLEMENTATION

## 4.1 Objectives of the System Design
The primary objective of the **Jump** system design is to construct a scalable, real-time, and autonomous defense mechanism that operates strictly on the principles of Zero Trust Architecture (ZTA). Specific design objectives include:
- **Autonomy**: Minimizing human intervention by allowing the "Trace" module to autonomously isolate threats using Pattern of Life (POL) profiling.
- **Low Overhead**: Ensuring the Python agent consumes minimal CPU and memory while maintaining constant telemetry collection.
- **Actionable Intelligence**: Providing administrators with immediate, natural language insights via the integrated AI (Groq/Cerebras) rather than cryptic log files.
- **Portability**: Packaging the entire stack into a single Windows executable via PyInstaller and Inno Setup for frictionless deployment.

## 4.2 Modular Decomposition of the Framework
The Jump framework is decomposed into distinct, independent micro-modules to ensure fault tolerance and ease of updates:
1. **Telemetry Collector (`agent_v4.py`)**: The core loop that polls OS-level metrics using `psutil`.
2. **Behavioral Engine (`pol_engine.py`)**: Maintains a running baseline of "normal" behavior (Pattern of Life).
3. **Trace Autonomous Response (`autonomous_response.py`)**: Executes surgical interventions (firewall blocks, process termination) based on anomaly scores.
4. **Cloud Database (`cloud_db_manager.py`)**: Handles persistent synchronization with the Supabase cloud infrastructure.
5. **Interactive Dashboard (`src/App_v3.jsx`)**: The React-based graphical interface for real-time monitoring and AI chat.

## 4.3 Detailed Backend and Frontend Dataflow
Data flows linearly from the OS kernel to the cloud dashboard. The Python agent acts as the central router, collecting data, scoring it, and serving it via FastAPI.

### 4.3.1 Operation Flowchart of the Python Agent
1. **Data Acquisition**: Agent queries `psutil.net_connections()` and `psutil.net_io_counters()` every 5 seconds.
2. **Contextualization**: IP addresses are mapped to their parent Process IDs (PIDs).
3. **Behavioral Analysis**: Data is passed to `pol_engine.py` to compare against historical baselines.
4. **Enforcement**: If the `anomaly_score` exceeds the threshold, `enforce_trace_response()` is triggered.
5. **API Serving**: Cleaned JSON objects are cached in memory for the FastAPI endpoints.

### 4.3.2 Zero Trust Scoring and AI Decision Logic
The Zero Trust engine does not rely on signatures. Instead, it uses a weighted scoring matrix:
- **Z-Score Anomaly**: Calculates standard deviations from the mean bandwidth usage.
- **Port Risk**: Evaluates if the connection uses a high-risk port (e.g., 445 SMB, 3389 RDP).
- **AI Triage**: If an anomaly is detected, the event is packaged into a prompt and sent to the LLM (Groq) for rapid classification and MITRE ATT&CK mapping.

## 4.4 System Specification and Database Design

### 4.4.1 Input/Output Processing for Real-Time Data
- **Inputs**: Live socket data, API Keys, `zero_trust_config.json` rule sets.
- **Outputs**: REST API JSON payloads, Windows Firewall rules, SIEM alerts.

### 4.4.2 Database Structure for Baseline Storage
The system utilizes **Supabase** (PostgreSQL) for cloud persistence.
- **`system_metrics`**: Stores 5-minute rollups of network throughput.
- **`active_connections`**: A volatile table representing current live sockets.
- **`security_alerts`**: A persistent ledger of Trace interventions and AI threat determinations.

### 4.4.3 Data Dictionary
| Field Name | Data Type | Description |
| :--- | :--- | :--- |
| `anomaly_score` | Integer | Calculated threat level from 0-100. |
| `process` | String | Name of the executable (e.g., `chrome.exe`). |
| `remote_ip` | String | The destination IP address of the socket. |
| `trust_level` | String | Enum: `trusted`, `caution`, `suspicious`. |
| `action` | String | Trace response (e.g., `block_connection`). |

## 4.5 Choice and Justification of Programming Technologies
- **Python 3.10+**: Chosen for its robust system-level libraries (`psutil`) and seamless integration with AI SDKs.
- **FastAPI**: Selected over Flask/Django for its extreme speed and native asynchronous capabilities, essential for real-time telemetry serving.
- **React.js & Tailwind CSS**: Chosen for the frontend to create a highly dynamic, "glassmorphic" dashboard that reflects live state changes without page reloads.
- **Supabase**: Selected over local SQLite for its real-time subscription capabilities and global threat intelligence sharing across multiple Jump nodes.

## 4.6 Comprehensive Program Documentation
The primary operational logic is housed in `agent_v4.py`. The agent utilizes threading to separate the synchronous `collector_thread` (which blocks on network analysis) from the asynchronous FastAPI web server, preventing UI freezing during heavy AI API calls.

## 4.7 Integration and Implementation Techniques
The framework bridges local OS constraints with cloud AI:
- **Environment Isolation**: `.env` files are used to securely inject API keys (Groq, AbuseIPDB, Supabase).
- **Executable Packaging**: `PyInstaller` is utilized in `build_exe.bat` to compile the Python environment and React build (`dist/`) into a single, dependency-free `Jump.exe`.
- **Installer Creation**: `Inno Setup` is used to build a professional Windows `.exe` installer that automatically handles `%LOCALAPPDATA%` pathing and firewall exceptions.

## 4.8 Module Specifications and API Documentation
The local agent exposes the following key endpoints:
- **`GET /api/connections`**: Returns an array of current network sockets mapped to trust scores.
- **`GET /api/metrics`**: Returns bandwidth Z-scores and current anomaly ratings.
- **`POST /api/ai-chat`**: Accepts a user query string and returns an AI-generated response using the active Trace context.

## 4.9 Hardware and System Resource Requirements
- **OS**: Windows 10 / Windows Server 2016 or newer.
- **CPU**: Dual-core processor (Quad-core recommended for rapid AI response serialization).
- **RAM**: Minimum 2GB (4GB recommended for extensive baseline caching).
- **Storage**: 500MB free disk space for local logs and executable.
- **Network**: Active internet connection required for LLM API resolution and Supabase synchronization.

## 4.10 Software Environment and Dependencies
- **Backend Libraries**: `psutil`, `fastapi`, `uvicorn`, `supabase`, `groq`, `cerebras`, `requests`.
- **Build Tools**: Node.js v18+ (for Vite/React build), PyInstaller 6.0+, Inno Setup 6.

## 4.11 User Training and Framework Deployment
Deployment is entirely automated for the end-user:
1. The administrator runs the `Jump_Setup.exe` generated by Inno Setup.
2. The application is installed to `%LOCALAPPDATA%\JumpAI` to prevent permission conflicts.
3. Upon launch, the user is presented with the React dashboard. The "Trace" AI analyst provides an immediate summary of the system state, requiring zero manual configuration or prior cybersecurity training.
