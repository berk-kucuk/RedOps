# RedOps – Web-based Red Team & Pentest Platform

RedOps is a modern web UI that orchestrates popular offensive security tools (Nmap, Nikto, Nuclei, DNS tools, and more) with real-time logs over WebSockets, safe process execution, and simple result management.

## ✨ Features

- Modern, responsive UI (dark theme)
- Real-time logs via WebSockets
- Async tool execution with progress
- Safe command building and input validation
- Results downloadable as JSON

### 🎯 Supported Tools
- Nmap – Port scanning and network discovery
- Nikto – Web server vulnerability scanning
- Nuclei – Template-based vulnerability scanning
- DNSRecon, DNSEnum, dig – DNS reconnaissance
- Subfinder – Passive subdomain discovery
- WhatWeb – Web technology fingerprinting
- httpx – HTTP probing
- ffuf – Directory fuzzing

## 🔧 Getting Started

### Requirements
- Python 3.10+
- Linux
- Pentest tools installed (if running outside Docker): nmap, nikto, nuclei, etc.

### 1) Clone
```bash
git clone <repository-url>
cd RedOps
```

### 2) Virtual Environment
```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### 3) Run
```bash
uvicorn main:app --host 0.0.0.0 --port 8000 --reload
# or
python main.py
```

Open http://localhost:8000

## 🐳 Docker (Kali-based)

A Kali-based Dockerfile is included for a stable, tool-rich runtime (nano/vim + common pentest tools).

```bash
docker compose up -d --build
```

- UI: http://localhost:8008
- Volumes:
  - ./results → /app/results (writable)
  - ./templates → /app/templates (ro)
  - ./static → /app/static (ro)
- Capabilities: NET_RAW, NET_ADMIN
- DNS: 1.1.1.1 inside the container

Useful commands:
```bash
# stop/remove containers
docker compose down
# also remove volumes (results are deleted)
docker compose down -v
# also remove images
docker compose down -v --rmi all
```

## 🌐 Usage
1. Open the UI
2. Pick a tool and target (IP, domain, or CIDR)
3. Optionally adjust tool options or presets
4. Start the scan and watch live logs
5. View/download results (JSON)

## 📡 API
- GET `/` – Dashboard
- GET `/api/tools` – Available tools
- GET `/api/scans` – List scans
- POST `/api/scans` – Start a scan
- GET `/api/scans/{scan_id}` – Scan status/details
- GET `/api/scans/{scan_id}/results` – Output
- DELETE `/api/scans/{scan_id}` – Cancel
- DELETE `/api/scans` – Clear completed
- WS `/ws/{scan_id}` – Live logs
- WS `/ws/global` – System updates

## 🛠️ Development Notes
- Execution and streaming are handled in `tools/executor.py`
- ANSI color codes are stripped for clean display
- Memory is bounded by limiting stored scans

## 🔐 Legal
Use only for lawful security testing. Scan systems you own or have explicit permission to test. The authors are not responsible for misuse.

## 🔮 Roadmap
- Auth & RBAC
- Redis-backed queue
- Rate limiting
- Scan templates & bulk jobs
- Reporting
- More tool integrations (Masscan, Gobuster, etc.)

## 📄 License
MIT
