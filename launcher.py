import os
import sys
import subprocess
import webbrowser
import time
from PIL import Image
from pystray import Icon, Menu, MenuItem
import threading
import signal

# Configuration
AGENT_SCRIPT = "agent_v4.py"
DASHBOARD_URL = "http://localhost:3000"  # Dev URL
# For production, it would be the path to index.html
PROD_DASHBOARD_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "dist", "index.html"))
FALLBACK_DASHBOARD_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "dashboard", "index.html"))

class JumpLauncher:
    def __init__(self):
        self.agent_process = None
        self.running = True
        self.icon = None

    def start_agent(self):
        """Start the FastAPI agent in the background with no console window."""
        try:
            # Detect if we are using the bundled python
            python_exe = sys.executable
            if "pythonw.exe" not in python_exe.lower():
                # If we are running from a regular python, try to find pythonw in the same dir
                base_dir = os.path.dirname(python_exe)
                pw = os.path.join(base_dir, "pythonw.exe")
                if os.path.exists(pw):
                    python_exe = pw

            # Use pythonw to prevent a terminal window from flashing
            # For Windows, we use creationflags to ensure no console
            creation_flags = 0
            if sys.platform == "win32":
                creation_flags = subprocess.CREATE_NO_WINDOW

            self.agent_process = subprocess.Popen(
                [sys.executable, AGENT_SCRIPT],
                creationflags=creation_flags,
                cwd=os.path.dirname(os.path.abspath(__file__))
            )
            print(f"Agent started with PID: {self.agent_process.pid}")
        except Exception as e:
            print(f"Failed to start agent: {e}")

    def stop_agent(self):
        """Stop the agent process."""
        if self.agent_process:
            if sys.platform == "win32":
                subprocess.call(['taskkill', '/F', '/T', '/PID', str(self.agent_process.pid)])
            else:
                self.agent_process.terminate()
            self.agent_process = None

    def open_dashboard(self):
        """Open the dashboard in the default browser."""
        import socket
        def is_port_open(port):
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                return s.connect_ex(('localhost', port)) == 0

        # Always prefer the live dev server
        if is_port_open(5173):
            webbrowser.open("http://localhost:5173")
        else:
            webbrowser.open(DASHBOARD_URL)

    def on_exit(self, icon, item):
        """Handle the exit command."""
        self.running = False
        self.stop_agent()
        icon.stop()

    def run(self):
        # Start the agent initially
        self.start_agent()

        # Load Icon
        icon_path = "jump_icon.ico"
        if not os.path.exists(icon_path):
            # Fallback if icon is missing
            image = Image.new('RGB', (64, 64), color=(0, 100, 255))
        else:
            image = Image.open(icon_path)

        # Create Tray Menu
        menu = Menu(
            MenuItem("Open Dashboard", self.open_dashboard, default=True),
            MenuItem("Restart Agent", self.restart_agent),
            Menu.SEPARATOR,
            MenuItem("Exit Jump", self.on_exit)
        )

        self.icon = Icon("Jump", image, "Jump Agent", menu)
        
        # Run the icon
        self.icon.run()

    def restart_agent(self, icon=None, item=None):
        self.stop_agent()
        time.sleep(1)
        self.start_agent()

if __name__ == "__main__":
    launcher = JumpLauncher()
    launcher.run()
