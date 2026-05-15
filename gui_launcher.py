import customtkinter as ctk
import os
import sys
import subprocess
import webbrowser
import socket
from PIL import Image

# --- Resolve the project root so all subprocess calls use the right cwd ---
if getattr(sys, 'frozen', False):
    # Running as a PyInstaller EXE
    BASE_DIR = sys._MEIPASS
    # For relative paths in the installation folder (like .env and dist/)
    EXE_DIR = os.path.dirname(sys.executable)
else:
    # Running as a script
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))
    EXE_DIR = BASE_DIR

# App Configuration
ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

# Setup user-writable data directory
DATA_DIR = os.path.join(os.environ.get('LOCALAPPDATA', os.path.expanduser("~")), "JumpAI")
os.makedirs(DATA_DIR, exist_ok=True)

class JumpGUI(ctk.CTk):
    def __init__(self):
        super().__init__()

        self.title("Jump - Enterprise Control Center")
        self.geometry("900x600")
        self.resizable(False, False)

        # State management
        self.agent_process = None
        self.node_process = None

        # Grid layout
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        # --- Sidebar ---
        self.sidebar_frame = ctk.CTkFrame(self, width=220, corner_radius=0)
        self.sidebar_frame.grid(row=0, column=0, rowspan=4, sticky="nsew")

        self.logo_label = ctk.CTkLabel(self.sidebar_frame, text="Jump", font=ctk.CTkFont(size=24, weight="bold"))
        self.logo_label.grid(row=0, column=0, padx=20, pady=(30, 20))

        self.status_nav = ctk.CTkButton(self.sidebar_frame, text="System Overview", font=ctk.CTkFont(weight="bold"), fg_color="#3b82f6")
        self.status_nav.grid(row=1, column=0, padx=20, pady=10)

        self.logs_nav = ctk.CTkButton(self.sidebar_frame, text="Security Logs", fg_color="transparent",
                                       text_color=("gray10", "gray90"), hover_color=("gray70", "gray30"),
                                       command=self.open_logs)
        self.logs_nav.grid(row=2, column=0, padx=20, pady=10)

        # --- Main Content ---
        self.main_frame = ctk.CTkFrame(self, fg_color="transparent")
        self.main_frame.grid(row=0, column=1, padx=30, pady=30, sticky="nsew")

        self.header = ctk.CTkLabel(self.main_frame, text="Defense Orchestrator", font=ctk.CTkFont(size=28, weight="bold"))
        self.header.pack(pady=(0, 10), anchor="w")

        self.sub_header = ctk.CTkLabel(self.main_frame, text="Monitor and control your neural security infrastructure.", text_color="gray")
        self.sub_header.pack(pady=(0, 30), anchor="w")

        # Status Cards
        self.cards_frame = ctk.CTkFrame(self.main_frame, fg_color="transparent")
        self.cards_frame.pack(fill="x", pady=10)

        self.agent_card = self.create_status_card(self.cards_frame, "Neural Agent", "OFFLINE", "#ef4444")
        self.agent_card.grid(row=0, column=0, padx=(0, 10), sticky="nsew")

        self.web_card = self.create_status_card(self.cards_frame, "Web Interface", "OFFLINE", "#ef4444")
        self.web_card.grid(row=0, column=1, padx=(10, 0), sticky="nsew")
        self.cards_frame.grid_columnconfigure((0, 1), weight=1)

        # Status log text box
        self.log_box = ctk.CTkTextbox(self.main_frame, height=80, font=ctk.CTkFont(size=11, family="Courier"), text_color="#10b981")
        self.log_box.pack(fill="x", pady=(10, 0))
        self.log_box.insert("end", "Ready. Select a deployment mode and click Initialize.\n")
        self.log_box.configure(state="disabled")

        # Action Area
        self.action_frame = ctk.CTkFrame(self.main_frame, corner_radius=15)
        self.action_frame.pack(fill="both", expand=True, pady=20)

        self.main_action_btn = ctk.CTkButton(self.action_frame, text="INITIALIZE ALL SYSTEMS",
                                              height=60, font=ctk.CTkFont(size=16, weight="bold"),
                                              command=self.toggle_all)
        self.main_action_btn.pack(pady=30, padx=60, fill="x")

        self.launch_btn = ctk.CTkButton(self.action_frame, text="OPEN DASHBOARD", height=50, state="disabled",
                                         fg_color="#151921", border_width=1, border_color="#3b82f6",
                                         font=ctk.CTkFont(size=14, weight="bold"), command=self.launch_dashboard)
        self.launch_btn.pack(pady=(0, 30), padx=60, fill="x")

        # Auto-monitoring
        self.after(2000, self.update_loop)

    def log(self, message):
        self.log_box.configure(state="normal")
        self.log_box.insert("end", f"> {message}\n")
        self.log_box.see("end")
        self.log_box.configure(state="disabled")

    def create_status_card(self, parent, title, status_text, color):
        frame = ctk.CTkFrame(parent, height=100)
        ctk.CTkLabel(frame, text=title, font=ctk.CTkFont(size=12, weight="bold"), text_color="gray").pack(pady=(12, 0), padx=20, anchor="w")
        indicator = ctk.CTkLabel(frame, text=status_text, font=ctk.CTkFont(size=20, weight="bold"), text_color=color)
        indicator.pack(pady=(4, 12), padx=20, anchor="w")
        frame.indicator = indicator
        return frame

    def kill_port_8000(self):
        """Kill any process running on port 8000 to avoid conflicts."""
        try:
            if sys.platform == "win32":
                # Find PID on port 8000
                output = subprocess.check_output('netstat -ano | findstr :8000', shell=True).decode()
                for line in output.strip().split('\n'):
                    if 'LISTENING' in line:
                        pid = line.strip().split()[-1]
                        self.log(f"Cleaning up port 8000 (PID {pid})...")
                        subprocess.run(f'taskkill /F /PID {pid}', shell=True)
            else:
                subprocess.run('fuser -k 8000/tcp', shell=True)
        except Exception:
            pass # Port likely already free

    def toggle_all(self):
        if self.agent_process is None and self.node_process is None:
            self.start_all()
        else:
            self.stop_all()

    def _get_python(self):
        """Return the correct Python executable path."""
        # Prefer the bundled python next to the launcher
        bundled = os.path.join(BASE_DIR, "python", "python.exe")
        if os.path.exists(bundled):
            return bundled
        return sys.executable

    def start_all(self):
        self.log("Initializing systems...")
        self.kill_port_8000()

        # --- Start Agent ---
        try:
            python_exe = self._get_python()
            
            if getattr(sys, 'frozen', False):
                # When running as an EXE, we call ourselves with the --agent flag
                args = [sys.executable, "--agent"]
                cwd = EXE_DIR
            else:
                # When running as a script, we call python agent_v4.py
                agent_script = os.path.join(BASE_DIR, "agent_v4.py")
                args = [python_exe, agent_script]
                cwd = BASE_DIR

            self.agent_process = subprocess.Popen(
                args,
                cwd=cwd,
                creationflags=subprocess.CREATE_NEW_CONSOLE if sys.platform == "win32" else 0
            )
            self.log(f"Agent started (PID {self.agent_process.pid})")
        except Exception as e:
            self.log(f"ERROR starting agent: {e}")

        self.log("Production mode: Agent serving dashboard at :8000")
        self.main_action_btn.configure(text="SHUTDOWN ALL SYSTEMS", fg_color="#ef4444", hover_color="#b91c1c")
        self.launch_btn.configure(state="normal")

    def stop_all(self):
        self.log("Shutting down systems...")

        if self.agent_process is not None:
            try:
                if sys.platform == "win32":
                    subprocess.call(
                        ["taskkill", "/F", "/T", "/PID", str(self.agent_process.pid)],
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
                    )
                else:
                    self.agent_process.terminate()
                self.log("Agent stopped.")
            except Exception as e:
                self.log(f"Error stopping Agent: {e}")

        self.agent_process = None
        self.main_action_btn.configure(text="INITIALIZE ALL SYSTEMS", fg_color="#3b82f6", hover_color="#1d4ed8")
        self.launch_btn.configure(state="disabled")

    def launch_dashboard(self):
        webbrowser.open("http://localhost:8000")

    def open_logs(self):
        # Open the debug log from the user-writable directory
        log_path = os.path.join(DATA_DIR, "agent_debug.log")
        if os.path.exists(log_path):
            os.startfile(log_path) if sys.platform == "win32" else webbrowser.open(log_path)
        else:
            self.log("No log file found yet.")

    def update_loop(self):
        # Agent check
        agent_alive = self.agent_process is not None and self.agent_process.poll() is None
        port_8000 = self.is_port_open(8000)

        if port_8000:
            self.agent_card.indicator.configure(text="ACTIVE", text_color="#10b981")
            self.web_card.indicator.configure(text="ONLINE", text_color="#10b981")
        elif agent_alive:
            self.agent_card.indicator.configure(text="STARTING...", text_color="#f59e0b")
            self.web_card.indicator.configure(text="OFFLINE", text_color="#ef4444")
        else:
            self.agent_card.indicator.configure(text="OFFLINE", text_color="#ef4444")
            self.web_card.indicator.configure(text="OFFLINE", text_color="#ef4444")
            if self.agent_process is not None:  # It crashed
                self.agent_process = None
                self.log("Agent process ended unexpectedly.")

        self.after(2000, self.update_loop)

    def is_port_open(self, port):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.3)
            return s.connect_ex(('localhost', port)) == 0

if __name__ == "__main__":
    # Check if we should run as the agent instead of the GUI
    if len(sys.argv) > 1 and sys.argv[1] == "--agent":
        from agent_v4 import run_agent
        run_agent()
    else:
        app = JumpGUI()
        app.mainloop()


