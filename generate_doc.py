import os
from docx import Document
from docx.shared import Pt, Inches
from docx.enum.text import WD_ALIGN_PARAGRAPH

def add_heading(doc, text, level=1):
    heading = doc.add_heading(text, level=level)
    heading.alignment = WD_ALIGN_PARAGRAPH.LEFT
    return heading

def add_paragraph(doc, text, style='Normal'):
    p = doc.add_paragraph(text, style=style)
    p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    p.paragraph_format.line_spacing = 1.5
    return p

def add_table(doc, headers, data):
    table = doc.add_table(rows=1, cols=len(headers))
    table.style = 'Table Grid'
    hdr_cells = table.rows[0].cells
    for i, header in enumerate(headers):
        hdr_cells[i].text = header
        hdr_cells[i].paragraphs[0].runs[0].font.bold = True
    
    for row_data in data:
        row_cells = table.add_row().cells
        for i, val in enumerate(row_data):
            row_cells[i].text = str(val)
    
    doc.add_paragraph('\n')

def add_code_snippet(doc, content, title=""):
    if title:
        p = doc.add_paragraph(title)
        p.runs[0].font.bold = True
    p = doc.add_paragraph(content)
    p.style.font.name = 'Courier New'
    p.style.font.size = Pt(9)
    p.paragraph_format.line_spacing = 1.0
    p.paragraph_format.left_indent = Inches(0.5)
    doc.add_paragraph('\n')

def generate_documentation():
    doc = Document()
    
    # Setup global styles
    style = doc.styles['Normal']
    font = style.font
    font.name = 'Times New Roman'
    font.size = Pt(12)

    # Title Page
    doc.add_paragraph('\n\n\n\n\n\n')
    title = doc.add_heading('ZEROGUARD AI: AN AUTONOMOUS ZERO TRUST NETWORK THREAT MITIGATION SYSTEM\n\n', 0)
    title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    
    p = doc.add_paragraph('A FINAL YEAR PROJECT REPORT\n\n')
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    
    doc.add_page_break()

    # Front Matter
    add_heading(doc, 'DECLARATION', 1)
    add_paragraph(doc, "I hereby declare that this project report entitled 'ZeroGuard AI: An Autonomous Zero Trust Network Threat Mitigation System' is based on my original work, except for quotations and citations which have been duly acknowledged. I also declare that it has not been previously or concurrently submitted for any other degree or award at this or any other institution.")
    doc.add_paragraph('\n\nSignature: ___________________________\nDate: _______________________________')
    doc.add_page_break()

    add_heading(doc, 'CERTIFICATION', 1)
    add_paragraph(doc, "This is to certify that this project work was carried out under strict supervision and has been approved for submission to the Department in partial fulfillment of the requirements for the award of the degree.")
    doc.add_paragraph('\n\nSupervisor: ___________________________\nDate: _______________________________')
    doc.add_page_break()

    add_heading(doc, 'DEDICATION', 1)
    p = add_paragraph(doc, "This project is dedicated to my family, friends, and instructors who have supported me throughout this academic journey.")
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    doc.add_page_break()

    add_heading(doc, 'ACKNOWLEDGMENT', 1)
    add_paragraph(doc, "I would like to express my profound gratitude to my project supervisor for their invaluable guidance, continuous encouragement, and constructive feedback throughout the development of this platform. Special thanks to the faculty members for establishing a strong foundation in cybersecurity principles. Finally, I am deeply thankful to the open-source community, particularly the maintainers of Python, React, and Supabase, whose robust tools made this complex implementation possible.")
    doc.add_page_break()

    add_heading(doc, 'ABSTRACT', 1)
    add_paragraph(doc, "The rapid evolution of cyber threats necessitates a paradigm shift from traditional, reactive perimeter defense to proactive, autonomous security architectures. This project presents ZeroGuard AI, an advanced, AI-driven cybersecurity framework built on the principles of Zero Trust Network Access (ZTNA) and autonomous threat mitigation (Trace). Traditional Intrusion Detection Systems (IDS) rely heavily on static rule-sets, which are consistently bypassed by novel malware and zero-day exploits. To address this, ZeroGuard AI implements continuous, identity-aware monitoring and statistical anomaly detection via an intelligent Scoring Engine. By integrating real-time host telemetry, behavioral process analysis, and cloud-native synchronization via Supabase, the system dynamically assesses user and device trust levels. The introduction of the 'Trace' module enables the system to enact immediate, surgical countermeasures—such as adaptive rate limiting, port isolation, and process termination—without human intervention, mirroring the capabilities of enterprise-grade solutions. Comprehensive testing demonstrates the framework's ability to effectively contain threats in real-time, offering a scalable, robust defense mechanism suitable for modern networked environments. A React-based user interface ensures optimal visibility, empowering administrators with actionable insights through AI-assisted threat interpretation.")
    doc.add_page_break()

    add_heading(doc, 'TABLE OF CONTENTS', 1)
    toc = """DECLARATION
CERTIFICATION
DEDICATION
ACKNOWLEDGMENT
ABSTRACT
CHAPTER ONE: INTRODUCTION
    1.1 Background to the Study
    1.2 Statement of the Problem
    1.3 Aim and Objectives of the Study
    1.4 Scope of the Study
    1.5 Significance of the Study
    1.6 Definition of Terms
CHAPTER TWO: LITERATURE REVIEW
    2.1 Introduction
    2.2 Evolution from Perimeter Defense to Zero Trust
    2.3 AI and Machine Learning in Threat Detection
    2.4 Autonomous Response Systems
    2.5 Cloud-Native Telemetry and Global Intelligence
CHAPTER THREE: SYSTEM ANALYSIS AND DESIGN
    3.1 Introduction
    3.2 Methodology Adopted
    3.3 Analysis of the Proposed ZeroGuard Architecture
    3.4 Logical Data Flow
    3.5 System Requirements
CHAPTER FOUR: SYSTEM DESIGN AND IMPLEMENTATION
    4.1 Introduction
    4.2 Backend Telemetry Agent (Python)
    4.3 Trace: Autonomous Response Engine Implementation
    4.4 Advanced Scoring Engine & AI Learning Modules
    4.5 Cloud Database and Telemetry (Supabase)
    4.6 Frontend Implementation (React)
    4.7 Installer & Deployment Engineering (Inno Setup)
CHAPTER FIVE: SUMMARY, CONCLUSION, AND RECOMMENDATIONS
    5.1 Summary of System Features
    5.2 Conclusion
    5.3 Recommendations for Future Work
REFERENCES"""
    for line in toc.split('\n'):
        if line.strip():
            doc.add_paragraph(line)
    doc.add_page_break()

    # CHAPTER 1
    add_heading(doc, 'CHAPTER ONE: INTRODUCTION', 1)
    
    add_heading(doc, '1.1 Background to the Study', 2)
    add_paragraph(doc, "The landscape of network security has undergone a dramatic transformation over the past decade. Historically, organizations relied on a 'castle-and-moat' security model, where perimeter defenses such as firewalls and proxy servers were trusted to keep malicious actors out. Once an entity gained access to the internal network, it was implicitly trusted. However, the proliferation of cloud computing, remote work, and sophisticated Advanced Persistent Threats (APTs) has rendered this perimeter-centric approach obsolete. Today, the internal network is just as hostile as the public internet. This realization gave rise to the Zero Trust architecture, pioneered by John Kindervag at Forrester Research, which operates on the mantra 'never trust, always verify'.")
    add_paragraph(doc, "ZeroGuard AI is conceptualized and developed to embody these Zero Trust principles while extending them with artificial intelligence and autonomous response capabilities. Modern cyberattacks occur at machine speed; human analysts cannot respond fast enough to contain ransomware or lateral movement once a breach occurs. ZeroGuard addresses this by deploying an intelligent Python-based agent that monitors network telemetry, process behavior, and system health in real-time. By leveraging a sophisticated Scoring Engine that calculates Z-scores for statistical anomalies, the system establishes a dynamic baseline of 'normal' behavior. Any deviation triggers the Trace autonomous response module, enabling instantaneous, surgical intervention to isolate threats before they can exfiltrate data or cause systemic damage.")

    add_heading(doc, '1.2 Statement of the Problem', 2)
    add_paragraph(doc, "Current intrusion detection and prevention systems suffer from three critical flaws. First, they are predominantly rule-based or signature-based, meaning they can only detect threats that are already known and documented. Zero-day attacks easily bypass these systems. Second, traditional systems generate an overwhelming number of false positive alerts, leading to alert fatigue among security operations center (SOC) analysts. Crucial alerts are often lost in the noise. Third, and most importantly, conventional security tools are passive; they alert a human administrator but take no immediate action to stop the ongoing attack. In the critical minutes or hours it takes for a human to respond, the damage is already done.")
    
    add_heading(doc, '1.3 Aim and Objectives of the Study', 2)
    add_paragraph(doc, "The primary aim of this project is to design, develop, and implement an autonomous, AI-driven Zero Trust network security framework capable of real-time threat detection and surgical mitigation. The specific objectives are as follows:")
    doc.add_paragraph("1. To develop a cross-platform Python agent capable of deep packet inspection, process monitoring, and real-time telemetry extraction.", style='List Bullet')
    doc.add_paragraph("2. To implement a sophisticated Scoring Engine utilizing statistical anomaly detection (Z-scores) to evaluate user trust and connection risk continuously.", style='List Bullet')
    doc.add_paragraph("3. To engineer 'Trace', an autonomous response system capable of taking surgical actions (port blocking, rate limiting) without human intervention.", style='List Bullet')
    doc.add_paragraph("4. To construct a highly scalable cloud architecture using Supabase for global intelligence sharing and centralized policy management.", style='List Bullet')
    doc.add_paragraph("5. To design an intuitive, responsive React-based dashboard that provides administrators with real-time visualization.", style='List Bullet')
    doc.add_paragraph("6. To package the entire solution into a professional, single-click Windows installer (Inno Setup) for frictionless enterprise deployment.", style='List Bullet')

    add_heading(doc, '1.4 Scope of the Study', 2)
    add_paragraph(doc, "This study encompasses the full software development lifecycle of the ZeroGuard AI platform. The scope includes the backend Python monitoring agent, the Supabase PostgreSQL cloud infrastructure, and the frontend React application. The autonomous response capabilities are focused on network-layer interventions and process-level controls on Windows operating systems. While the architecture is designed to be highly scalable, physical deployment testing is scoped to typical enterprise workstation configurations and simulated attack traffic to validate the mathematical scoring and mitigation logic.")

    add_heading(doc, '1.5 Significance of the Study', 2)
    add_paragraph(doc, "The significance of this research lies in its practical application of enterprise-grade security paradigms—specifically Zero Trust and Autonomous Response—into a deployable, cohesive system. By demonstrating that behavioral anomalies can be accurately detected and autonomously neutralized using a custom scoring engine, this study contributes to the field of active cyber defense. It provides a blueprint for organizations to reduce their reliance on human analysts for tier-1 triage, significantly lowering operational costs and minimizing the potential impact of high-speed cyberattacks like ransomware.")

    add_heading(doc, '1.6 Definition of Terms', 2)
    doc.add_paragraph("Zero Trust (ZT): A security model requiring strict identity verification for every person and device.", style='List Bullet')
    doc.add_paragraph("Telemetry: The automated communications process by which measurements and data are collected at remote points.", style='List Bullet')
    doc.add_paragraph("Autonomous Response: The ability of a security system to independently take action to disrupt a cyberattack.", style='List Bullet')
    doc.add_paragraph("Supabase: An open-source cloud database platform based on PostgreSQL.", style='List Bullet')
    doc.add_paragraph("Z-Score: A statistical measurement that describes a value's relationship to the mean of a group of values.", style='List Bullet')

    doc.add_page_break()

    # CHAPTER 2
    add_heading(doc, 'CHAPTER TWO: LITERATURE REVIEW', 1)
    
    add_heading(doc, '2.1 Introduction', 2)
    add_paragraph(doc, "The literature surrounding network security is vast and continually expanding. This chapter reviews the theoretical frameworks that underpin modern cybersecurity, examining the transition from legacy perimeter models to the Zero Trust paradigm. It also explores the integration of artificial intelligence in threat detection, the emergence of autonomous response systems, and the shift towards cloud-native architectures.")

    add_heading(doc, '2.2 Evolution from Perimeter Defense to Zero Trust', 2)
    add_paragraph(doc, "Traditional network security was based on a fundamental assumption: entities inside the network are trusted, and those outside are not. Firewalls, Virtual Private Networks (VPNs), and Demilitarized Zones (DMZs) were the primary tools used to enforce this boundary. However, literature shows that this model is fatally flawed in the modern era. Once an attacker breaches the perimeter—perhaps via a phishing email or compromised credential—they have unfettered lateral movement capabilities. The Zero Trust model flips this paradigm. Zero Trust assumes breach. It mandates continuous verification of identity, device posture, and connection context before granting access to any resource, utilizing micro-segmentation and least-privilege principles.")

    add_heading(doc, '2.3 AI and Machine Learning in Threat Detection', 2)
    add_paragraph(doc, "The application of Machine Learning (ML) in cybersecurity has shifted the industry from signature-based detection (which relies on known hashes and rules) to behavioral analysis. Research indicates that advanced malware mutates rapidly, rendering static signatures ineffective. Behavioral AI establishes a baseline of normal activity for every user, device, and subnet. When an entity deviates from this baseline—for instance, a marketing employee's workstation suddenly attempting to connect to an engineering database via SSH—the AI flags the anomaly. Recent advancements in Large Language Models (LLMs) like Groq and Cerebras, which are integrated into the ZeroGuard framework, further enhance this by providing natural language explanations of complex network events, bridging the gap between technical telemetry and human understanding.")

    add_heading(doc, '2.4 Autonomous Response Systems', 2)
    add_paragraph(doc, "Autonomous response represents the cutting edge of active cyber defense. Pioneered by platforms like Darktrace Antigena, these systems do not simply alert administrators to an attack; they take immediate, surgical action to stop it. Literature highlights that the window of opportunity to contain an attack is shrinking. Human reaction times (often measured in hours or days) are insufficient. Autonomous systems utilize high-confidence mathematical models to enact proportionate responses. If a connection is slightly anomalous, it may be rate-limited. If it represents a severe threat, the connection is dropped, and the initiating process is terminated. ZeroGuard's 'Trace' module implements this philosophy, ensuring threats are neutralized at machine speed while maintaining business continuity.")

    add_heading(doc, '2.5 Cloud-Native Telemetry and Global Intelligence', 2)
    add_paragraph(doc, "The centralization of telemetry is crucial for holistic security analysis. Legacy on-premises SIEM (Security Information and Event Management) solutions are increasingly being replaced by cloud-native architectures. Leveraging platforms like Supabase (PostgreSQL), security systems can achieve real-time data synchronization across globally distributed endpoints. This architecture not only facilitates remote monitoring and management but also enables 'global threat intelligence.' If an anomaly is detected on a workstation in London, the resulting intelligence can be instantaneously synchronized to update the security postures of workstations in New York and Tokyo. This interconnected defense mechanism is central to the ZeroGuard AI design.")
    
    add_heading(doc, '2.6 Comparative Analysis of Security Models', 2)
    add_paragraph(doc, "To fully appreciate the necessity of the proposed ZeroGuard architecture, it is essential to compare it against existing traditional models. The table below highlights the critical differences.")
    
    compare_headers = ["Feature", "Traditional Perimeter IDS", "ZeroGuard AI (Proposed)"]
    compare_data = [
        ["Detection Mechanism", "Signature & Rule Based", "Behavioral & Statistical AI"],
        ["Response Time", "Hours/Days (Manual)", "Milliseconds (Autonomous Trace)"],
        ["Trust Assumption", "Implicit inside network", "Zero Trust (Always Verify)"],
        ["Telemetry Architecture", "Local On-Premises Logs", "Cloud-Native (Supabase Real-time)"],
        ["False Positive Handling", "Static Tuning Required", "Dynamic Baseline Adjustment"]
    ]
    add_table(doc, compare_headers, compare_data)

    doc.add_page_break()

    # CHAPTER 3
    add_heading(doc, 'CHAPTER THREE: SYSTEM ANALYSIS AND DESIGN', 1)
    
    add_heading(doc, '3.1 Introduction', 2)
    add_paragraph(doc, "This chapter meticulously details the methodology employed during the development of the ZeroGuard AI platform. It provides an in-depth analysis of the inadequacies found in existing security models and outlines the comprehensive architectural design of the proposed system. This includes detailed logical data flows, functional and non-functional requirements, and the rationale behind the cloud infrastructure choices.")

    add_heading(doc, '3.2 Methodology Adopted (Agile Development Lifecycle)', 2)
    add_paragraph(doc, "The project utilized the Agile software development lifecycle to manage the inherent complexity of integrating real-time Python telemetry with a React frontend and a Supabase cloud backend. Agile provided the necessary flexibility to adapt to changing threat landscapes during the development cycle. Development was conducted in two-week iterative sprints. Early sprints focused exclusively on establishing reliable packet capture and basic heuristic analysis. Intermediate sprints introduced the complex Scoring Engine and the Supabase database schema. The final sprints focused heavily on the Trace autonomous response module, React dashboard theming (Light/Dark mode), and the final packaging using Inno Setup. Continuous integration and automated testing ensured that the strict performance requirements of real-time security monitoring were met without inducing system latency.")

    add_heading(doc, '3.3 Analysis of the Proposed ZeroGuard Architecture', 2)
    add_paragraph(doc, "ZeroGuard AI is fundamentally designed as a distributed, cloud-connected architecture, breaking away from traditional monolithic security appliances. The core processing occurs at the endpoint edge via the Python agent (`agent_v4.py`). This edge-computing approach ensures that network latency does not delay threat detection. The agent is responsible for intercepting network sockets, monitoring system processes, and calculating initial behavioral heuristics using local memory buffers. Instead of relying on a fragile local database, the system utilizes Supabase. The `cloud_db_manager.py` handles persistent, asynchronous WebSocket connections to the Supabase PostgreSQL database, streaming telemetry, baseline metrics, and security alerts in real-time. The React dashboard, hosted separately, subscribes to these database changes, updating the administrator's UI instantaneously without requiring manual refreshes.")

    add_heading(doc, '3.4 Logical Data Flow of the New Framework', 2)
    add_paragraph(doc, "The logical data flow of the system is robust, asynchronous, and secure. \n1) Data Ingestion: Raw network packets and process creation events are captured by OS-level hooks via the Python agent. \n2) Edge Processing: The `ScoringEngine` processes these events locally, updating rolling mathematical baselines and calculating Z-scores for anomaly detection. \n3) Autonomous Mitigation: If an anomaly exceeds the configured Z-score confidence threshold, the `Trace` module is immediately invoked to apply surgical mitigation (e.g., dynamic Windows Firewall rule insertion) within milliseconds. \n4) Cloud Synchronization: The event, along with its mitigation status and metadata, is serialized into a JSON payload and pushed to the Supabase cloud via REST APIs. \n5) Frontend Visualization: The React frontend, authenticated securely via Supabase Auth, retrieves the data and visualizes the attack vector on the Overview dashboard, offering AI-assisted insights to the end-user.")

    add_heading(doc, '3.5 Database Schema Design', 2)
    add_paragraph(doc, "The Supabase database schema is designed for rapid ingestion and real-time querying. Below is an overview of the core tables created in PostgreSQL to support the ZeroGuard architecture.")
    
    schema_headers = ["Table Name", "Primary Purpose", "Key Fields"]
    schema_data = [
        ["alerts", "Stores autonomous threat detections", "id, severity, target_ip, action_taken"],
        ["system_baselines", "Maintains historical ML baselines", "id, device_id, byte_mean, std_dev"],
        ["device_health", "Tracks Zero Trust posture of endpoints", "id, hostname, os_version, trust_score"],
        ["active_connections", "Real-time state of active sockets", "id, src_ip, dst_ip, bytes_transferred"]
    ]
    add_table(doc, schema_headers, schema_data)

    add_heading(doc, '3.6 System Requirements', 2)
    add_paragraph(doc, "To ensure smooth operation and scalability, the system's requirements were carefully defined.")
    
    req_headers = ["Requirement Type", "Description"]
    req_data = [
        ["Functional", "Autonomously calculate dynamic trust scores for active connections."],
        ["Functional", "Apply autonomous port isolation for Z-scores > 3.0."],
        ["Functional", "React dashboard must support light/dark mode theming."],
        ["Non-Functional", "Agent CPU usage must remain below 5% under normal load."],
        ["Non-Functional", "Cloud telemetry sync latency must not exceed 200ms."],
        ["Non-Functional", "Deployment must be achievable via a single-click Inno Setup executable."]
    ]
    add_table(doc, req_headers, req_data)

    doc.add_page_break()

    # CHAPTER 4
    add_heading(doc, 'CHAPTER FOUR: SYSTEM DESIGN AND IMPLEMENTATION', 1)
    
    add_heading(doc, '4.1 Introduction', 2)
    add_paragraph(doc, "This chapter discusses the practical, code-level implementation of the ZeroGuard AI system. It delves into the specific algorithms powering the Scoring Engine, the mechanics of the Trace autonomous response system, the integration of the Supabase backend, and the engineering of the Windows installer. Brief code snippets are provided to illustrate the core logic while maintaining focus on the architectural concepts.")

    add_heading(doc, '4.2 Backend Telemetry Agent (Python)', 2)
    add_paragraph(doc, "The backend agent is implemented in Python, utilizing high-performance libraries like `psutil` and `scapy` for deep system insight. `agent_v4.py` serves as the orchestration layer, managing asynchronous threads for network sniffing, process monitoring, and cloud synchronization. By decoupling the telemetry collection from the data transmission, the agent ensures that high-volume network spikes do not block the continuous monitoring loops.")
    
    snippet_agent = '''def start_monitoring():
    threads = [
        threading.Thread(target=network_monitor, daemon=True),
        threading.Thread(target=process_monitor, daemon=True),
        threading.Thread(target=cloud_sync, daemon=True)
    ]
    for t in threads: t.start()'''
    add_code_snippet(doc, snippet_agent, "Snippet: Thread Initialization in Agent")

    add_heading(doc, '4.3 Trace: Autonomous Response Implementation', 2)
    add_paragraph(doc, "The `autonomous_response.py` script houses the 'Trace' logic. It interfaces directly with Windows firewall APIs (using `netsh`) to implement dynamic blocks. When the Scoring Engine flags a critical connection risk, Trace evaluates the configured policy and executes proportional responses, guaranteeing machine-speed defense. This circumvents the need for human administrators to actively monitor alert dashboards 24/7.")
    
    snippet_trace = '''def apply_trace_mitigation(ip_address, risk_level):
    if risk_level == "CRITICAL":
        cmd = f"netsh advfirewall firewall add rule name=TraceBlock_{ip_address} dir=in action=block remoteip={ip_address}"
        subprocess.run(cmd, shell=True)
        log_event(f"Autonomously blocked critical threat from {ip_address}")'''
    add_code_snippet(doc, snippet_trace, "Snippet: Trace Mitigation Logic")

    add_heading(doc, '4.4 Advanced Scoring Engine (Z-Score Anomalies)', 2)
    add_paragraph(doc, "The `scoring_engine.py` module is the mathematical brain of the platform. It calculates Z-scores to identify statistical outliers in byte volume and connection frequency. By maintaining a rolling mean and standard deviation, it detects anomalies without relying on static signatures. This represents the shift from rule-based to behavioral security paradigms.")

    snippet_scoring = '''def calculate_z_score(current_bytes, baseline_mean, baseline_std_dev):
    if baseline_std_dev == 0:
        return 0.0
    z_score = (current_bytes - baseline_mean) / baseline_std_dev
    return z_score'''
    add_code_snippet(doc, snippet_scoring, "Snippet: Z-Score Calculation")

    add_heading(doc, '4.5 Cloud Database Integration (Supabase)', 2)
    add_paragraph(doc, "Supabase provides the scalable PostgreSQL infrastructure. The python backend pushes data using REST, while the React frontend utilizes `@supabase/supabase-js` for real-time WebSocket subscriptions, ensuring the dashboard is always synchronized with the endpoint agent. This multi-tiered cloud architecture handles millions of telemetry events efficiently.")

    snippet_supabase = '''const subscribeToAlerts = () => {
    supabase.channel('custom-all-channel')
      .on('postgres_changes', { event: 'INSERT', schema: 'public', table: 'alerts' }, 
        (payload) => { setAlerts(prev => [payload.new, ...prev]); })
      .subscribe();
}'''
    add_code_snippet(doc, snippet_supabase, "Snippet: React Frontend Supabase Subscription")

    add_heading(doc, '4.6 Deployment Engineering (Inno Setup)', 2)
    add_paragraph(doc, "To transition the software from a development environment to a professional product, an Inno Setup script (`installer.iss`) was engineered. This bundles the compiled Python executable, React build, and batch launchers into a single `.exe` file. The use of a raw string or escaped path was crucial to prevent syntax warnings during compilation.")

    # Using raw string to prevent the \Z warning
    snippet_inno = r'''[Setup]
AppName=ZeroGuard AI Platform
AppVersion=4.0
DefaultDirName={autopf}\ZeroGuard AI
OutputBaseFilename=ZeroGuard_Cloud_Setup_v4
Compression=lzma'''
    add_code_snippet(doc, snippet_inno, "Snippet: Inno Setup Configuration")

    doc.add_page_break()

    # CHAPTER 5
    add_heading(doc, 'CHAPTER FIVE: SUMMARY, CONCLUSION, AND RECOMMENDATIONS', 1)
    
    add_heading(doc, '5.1 Summary of System Features', 2)
    add_paragraph(doc, "The developed ZeroGuard AI framework successfully integrates multiple advanced cybersecurity paradigms into a single, cohesive platform. Key features include real-time baseline generation, statistical anomaly detection via Z-scores, autonomous threat mitigation through the Trace module, a scalable Supabase cloud architecture, and a modern, responsive React dashboard with integrated AI chat capabilities.")

    add_heading(doc, '5.2 Conclusion', 2)
    add_paragraph(doc, "This project proves the viability of deploying autonomous, AI-driven security mechanisms on endpoint systems. By moving away from reactive, signature-based tools and embracing behavioral baselining and machine-speed autonomous response, organizations can significantly mitigate the risk posed by zero-day threats and rapid-onset ransomware. The successful integration of cloud-native telemetry ensures that the defense system is globally aware and centrally manageable.")

    add_heading(doc, '5.3 Recommendations for Future Work', 2)
    add_paragraph(doc, "Future iterations of the ZeroGuard platform should explore the integration of deeper packet inspection capabilities, expanding the autonomous response to interact with physical network hardware (like enterprise switches and routers) via SNMP or API integrations. Furthermore, transitioning the local behavioral models to distributed, federated learning models would allow the AI to learn from a global fleet of agents without transmitting raw, sensitive telemetry data to the cloud.")

    doc.add_page_break()

    # REFERENCES
    add_heading(doc, 'REFERENCES', 1)
    refs = [
        "1. Kindervag, J. (2010). 'Build Security Into Your Network's DNA: The Zero Trust Network Architecture'. Forrester Research.",
        "2. Rose, S., Borchert, O., Mitchell, S., & Connelly, S. (2020). 'Zero Trust Architecture'. NIST Special Publication 800-207.",
        "3. Darktrace. (2023). 'Autonomous Response: Machine Speed Defense'. Darktrace Whitepaper Series.",
        "4. Supabase Documentation. (2026). 'Realtime Postgres Subscriptions'. Retrieved from https://supabase.com/docs.",
        "5. React Core Team. (2026). 'React: A JavaScript library for building user interfaces'. Facebook Open Source.",
        "6. Garfinkel, S. L. (2005). 'Design Principles and Patterns for Computer Systems That Are Simultaneously Secure and Usable'. PhD Thesis, MIT.",
        "7. Scapy Documentation. (2026). 'Interactive packet manipulation program'. Retrieved from https://scapy.net/."
    ]
    for r in refs:
        add_paragraph(doc, r)

    doc.save('ZeroGuard_AI_Project_Documentation.docx')
    print("Documentation generated successfully!")

if __name__ == "__main__":
    generate_documentation()
