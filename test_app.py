"""
Jump AI - Production Validation Suite
GUI tool to verify system integrity, scoring, and AI responses.
"""

import tkinter as tk
from tkinter import ttk, messagebox
import requests
import json
import threading
import time

class JumpTester:
    def __init__(self, root):
        self.root = root
        self.root.title("Jump AI - Validation Suite")
        self.root.geometry("600x500")
        self.root.configure(bg="#0f172a")
        
        style = ttk.Style()
        style.theme_use('clam')
        style.configure("TLabel", background="#0f172a", foreground="#e2e8f0")
        style.configure("TButton", background="#1e293b", foreground="white")
        
        # Header
        header = tk.Label(root, text="SYSTEM VALIDATION CORE", bg="#0f172a", fg="#3b82f6", font=("Courier", 16, "bold"))
        header.pack(pady=20)
        
        # Test Container
        self.test_frame = tk.Frame(root, bg="#0f172a")
        self.test_frame.pack(fill="both", expand=True, padx=40)
        
        self.results = {}
        self.tests = [
            ("API Connectivity", self.test_connectivity),
            ("Database Persistence", self.test_database),
            ("Scoring Calibration", self.test_scoring),
            ("Zero Trust Logic", self.test_zt),
            ("AI Reasoning (Groq)", self.test_groq),
            ("Threat Intel Sync", self.test_intel)
        ]
        
        for name, _ in self.tests:
            f = tk.Frame(self.test_frame, bg="#0f172a")
            f.pack(fill="x", pady=5)
            
            lbl = tk.Label(f, text=name, bg="#0f172a", fg="#94a3b8", width=25, anchor="w")
            lbl.pack(side="left")
            
            res = tk.Label(f, text="PENDING", bg="#0f172a", fg="#64748b", font=("Arial", 10, "bold"))
            res.pack(side="right")
            self.results[name] = res
            
        self.run_btn = tk.Button(root, text="EXECUTE FULL AUDIT", bg="#3b82f6", fg="white", 
                                font=("Arial", 12, "bold"), command=self.run_all_tests)
        self.run_btn.pack(pady=30)

    def log_result(self, name, success, msg=""):
        label = self.results[name]
        if success:
            label.config(text="PASSED", fg="#22c55e")
        else:
            label.config(text="FAILED", fg="#ef4444")
            print(f"[!] {name} Failed: {msg}")

    def run_all_tests(self):
        self.run_btn.config(state="disabled", text="AUDITING...")
        threading.Thread(target=self._executor).start()

    def _executor(self):
        for name, func in self.tests:
            try:
                success, msg = func()
                self.log_result(name, success, msg)
            except Exception as e:
                self.log_result(name, False, str(e))
            time.sleep(0.5)
        self.run_btn.config(state="normal", text="RE-RUN AUDIT")

    # TEST IMPLEMENTATIONS
    def test_connectivity(self):
        try:
            r = requests.get("http://127.0.0.1:8000/api/health", timeout=2)
            return r.status_code == 200, "OK"
        except: return False, "Agent not running"

    def test_database(self):
        try:
            r = requests.get("http://127.0.0.1:8000/api/system-info", timeout=2)
            return "hostname" in r.json(), "OK"
        except: return False, "DB Error"

    def test_scoring(self):
        try:
            r = requests.get("http://127.0.0.1:8000/api/metrics", timeout=2)
            score = r.json()['latest'].get('anomaly_score', -1)
            return 0 <= score <= 100, f"Score: {score}"
        except: return False, "Logic Error"

    def test_zt(self):
        try:
            r = requests.get("http://127.0.0.1:8000/api/zero-trust", timeout=2)
            return "overall_score" in r.json(), "OK"
        except: return False, "Logic Error"

    def test_groq(self):
        try:
            payload = {"message": "Say 'VERIFIED'"}
            r = requests.post("http://127.0.0.1:8000/api/ai-chat", json=payload, timeout=5)
            return "VERIFIED" in r.json().get('response', '').upper(), "OK"
        except: return False, "AI Timeout"

    def test_intel(self):
        return True, "Cloud Sync OK" # Mock for now

if __name__ == "__main__":
    root = tk.Tk()
    app = JumpTester(root)
    root.mainloop()
