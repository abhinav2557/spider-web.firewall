# Spider-Web Firewall V2 — Desktop Prototype

## What's new
- Dark security operations dashboard with severity counters.
- Synthetic event generator and explainable event details.
- SQLite-backed event history that persists between launches.
- SHA-256 hash-chained audit records with a verification action.
- Offline website-address heuristic checks (not a reputation lookup).
- Monitoring controls for the demo event generator.
- Clear prototype boundaries and human-review guidance.

## Run on Windows
1. Install Python 3.10 or later and enable **Add Python to PATH**.
2. Extract this folder.
3. Open Command Prompt or PowerShell inside this folder.
4. Run `python spider_web_v2.py`.

Or double-click `run_windows.bat`.

## Important limitations
This is a defensive learning prototype. Events are synthetic. It does not capture or inspect packets, scan other devices, block traffic, change Windows Defender Firewall rules, install a VPN, or enforce Android network policy. The website checker uses simple offline formatting heuristics and cannot certify a website as safe. The audit hash chain makes accidental edits detectable when verified, but it is not a secure remote log or protection against an administrator who can rewrite the database and recompute the chain.

## Next integration stage
RAVAN should connect through an authenticated, permission-scoped local API. Windows Firewall and Android VPN adapters must be separate, opt-in modules with explicit user confirmation, least-privilege permissions, tests, and clear reporting of whether enforcement is actually active. Do not represent this desktop prototype as a production firewall.
we are trying to make it further more advance to the next generational usage 
