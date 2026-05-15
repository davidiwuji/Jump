# Jump AI - Stage 1 to Stage 2 Migration Guide

Upgrading to Stage 2 introduces major enhancements to the AI intelligence layer, behavioral network parsing, and the interactive dashboard. Follow these steps to migrate cleanly without conflicts.

## 1. File Replacements
Stage 2 introduces two new core files replacing their Stage 1 equivalents:
- **Backend:** Copy/rename `agent_v2.py` as your active `agent.py` script. The original script can be archived as `agent_stage1.bak`.
- **Frontend:** Copy/rename `App_v2.jsx` as your active `src/App.jsx` component.

## 2. Dependencies
No new pip packages are strictly required. Stage 2 utilizes standard Python batteries-included modules along with the existing `psutil`, `fastapi`, `uvicorn`, `cerebras-cloud-sdk`, and `requests` installations from Stage 1. 
*Note:* Ensure your Cerebras API Key is pasted into `agent_v2.py` line 16 as it was in Stage 1!

## 3. Storage & Baseline Persistence
Stage 2 transitions `baseline.json` from a generic array format to a strictly parsed analytical dictionary (`sample_count`, `metrics`, `historical_samples`, etc.).

### Automatic Migration
If `agent_v2.py` detects a Stage 1 structure in `baseline.json` during startup, it will securely ignore it and **restart fresh learning**. It is perfectly safe to leave your old file alone; however, Stage 1 learning data will not carry over due to algorithmic upgrades. 
### Manual Verification
1.  **Backup the old log**: `cp baseline.json baseline_stage1.json.bak`
2.  **To start fresh natively**: simply delete `baseline.json` entirely. 

Stage 2 also introduces `alerts.log`. If it does not exist, the agent automatically creates it and seamlessly integrates your threat alerts into it.

## 4. Run the Stack
Run exactly as you did in Stage 1!
```bash
# Terminal 1 - Backend Agent
python agent.py

# Terminal 2 - React Dashboard
npm run dev
```

## 5. What to expect in the Dashboard?
Upon loading the new Dashboard, you will now see:
* A `Process Stats` tab detailing metrics, bytes, and connections specifically mapped back to processes like `chrome.exe` or `vscode.exe`.
* The `Overview` dashboard will slowly populate a circular progress ring until it hits `120 samples` (10 minutes) indicating `Baseline Learning` is complete.
* The `Connections` and `Alerts` UI now support strict visually encoded levels indicating Zero Trust severity.
