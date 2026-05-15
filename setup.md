# Intrusion Detection System - Setup Guide

The Intrusion Detection System is a university MVP project built on Zero Trust principles. It combines a lightweight background Python agent (which monitors local machine network traffic and interacts directly with Cerebras AI) and an interactive React dashboard built strictly with live data in a dark-mode theme.

## Prerequisites
- Node.js & npm
- Python 3.8+
- Active internet connection

## 1. Setup the Backend Agent
1. **Install dependencies**. Ensure you have Python installed, then install the required `psutil` and FastAPI packages using:
   ```bash
   pip install -r requirements.txt
   ```
2. **Add Your Cerebras API Key**. Open `agent.py` in your text editor and at the very top of the file, find this line:
   ```python
   CEREBRAS_API_KEY = "YOUR_API_KEY_HERE"
   ```
   Replace `"YOUR_API_KEY_HERE"` with your valid Cerebras API key.
3. **Start the Agent**. Run the script in the background. It will automatically poll `psutil` every 5 seconds. Avoid closing this terminal window.
   ```bash
   python agent.py
   ```

## 2. Setup the Frontend Dashboard
1. **Install dependencies**. The React app dependencies are managed via Vite and npm. Install them first:
   ```bash
   npm install
   ```
2. **Start the React app**.
   ```bash
   npm run dev
   ```
3. **Open the Dashboard**. In your browser, navigate to the local URL provided by Vite (typically `http://localhost:5173`).

## 3. Verification Steps
- When both are running, the dashboard's top right corner should display a green blushing **"LIVE"** indicator. 
- Disconnecting or killing `agent.py` will turn the status indicator red to show **"OFFLINE"**, along with a visual banner warning, and correctly preserve whatever metrics it historically pulled.
- To rapidly test AI inference (Anomaly Explanation or Threat Intel checks), open your browser on several known bad ports (such as `139` or `445` if reachable, or simulate it locally depending on your OS configuration). This will provoke a high threat score, trigger API assessment, and inject the AI's direct analysis onto your Alerts dashboard marked with a purple `✦ AI` flag.
