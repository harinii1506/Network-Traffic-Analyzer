# SPECTRE | Full-Stack Network Traffic Analyzer

SPECTRE is a production-ready, full-stack cybersecurity packet ingestion and traffic flow telemetry platform. It streams live network frames from Scapy-driven backend sniffers to a modern dark-theme React Next.js dashboard using WebSockets. It also includes forensic offline PCAP data analyzers.

---

## Technical Stack & Architecture

- **Backend Daemon**: FastAPI, Scapy (threaded live ingestion via `AsyncSniffer`), Pydantic (data parsing models), WebSocket streaming.
- **Frontend Dashboard**: Next.js 15 (App Router), React, TypeScript, Zustand (state management), Tailwind CSS (curated deep dark glassmorphism theme), Recharts (packet timeline, protocol doughnut, IP histograms), Lucide Icons, Sonner toasts.
- **Data Pipeline**: Raw binary frames parsed to JSON layers -> WebSocket buffer -> Zustand state store updates -> Recharts live rendering.

---

## Features

### 1. Operations Dashboard
- Live dashboard displaying:
  - **Packets per second**: Live network throughput updates.
  - **Total Session Packets**: Memory buffer load indicator.
  - **Active Connective Hosts**: Tracks count of distinct source IP nodes.
  - **System Sniffing Status**: Select interfaces or observe mock fallbacks.
- Live-updating Recharts visualizations:
  - Protocol division doughnut chart.
  - Interactive top Destination / Source IP histograms.
  - Network timeline AreaChart tracking live throughput flow.

### 2. Live Capture Panel
- Direct start, stop, and session reset controls.
- Fast, searchable results table with filters and protocol identifier badges:
  - <span style="color:#6366f1">TCP (Blue badge)</span>
  - <span style="color:#10b981">UDP (Green badge)</span>
  - <span style="color:#f59e0b">ICMP (Yellow badge)</span>
  - <span style="color:#64748b">Other (Gray badge)</span>
- Autoscroll-to-bottom toggle to latch on to incoming streams.
- Instant CSV and JSON downloads.

### 3. Packet Inspector Drawer
- Click packet row to slide open context panel:
  - **General Info**: Packet statistics, byte length, layers stack checklist.
  - **Decoded Header Fields**: Inspect nested structures (IP version, checksum, TTL, TCP flags, Ack sequence).
  - **Wireshark Hex dump**: Alignments in 16-byte columns with ASCII summaries.
  - **ASCII Raw Payload**: Strings extraction for payloads.

### 4. Forensic PCAP Analyzer
- Dropzone for `.pcap` and `.pcapng` logs.
- Automatic scanning loader.
- Detailed statistics view showing protocols distribution, top IP traffic, and timelines.
- Integrated `PacketTable` view featuring the full inspector drawer experience.
- Instant client-side CSV / JSON report downloads.

---

## Directory Structure

```
.
├── main.py                # FastAPI server entry point
├── capture_manager.py     # Background worker thread & ws manager
├── pcap_parser.py         # Packet and PCAP file parsing utility
├── schemas.py             # Pydantic data schemas
├── requirements.txt       # Python backend dependencies
├── package.json           # Root package.json (run scripts)
├── README.md              # Project details and setup instructions
├── capture.pcapng         # Local test PCAP file
└── frontend/              # Next.js 15 React application
    ├── package.json
    ├── src/
    │   ├── app/           # App route pages (Home, Live, PCAP)
    │   ├── components/    # Reusable UI widgets and drawers
    │   ├── store/         # Zustand global state configurations
    │   └── lib/           # Utility class generators
```

---

## Setup & Execution Guide

### Prerequisites

1. **Python 3.10+** (tested up to 3.14)
2. **Node.js v18.0+**
3. **Npcap (Windows Only)**:
   - Live network packet sniffing requires **Npcap** or WinPcap to be installed on Windows.
   - [Download Npcap here](https://npcap.com/#download) (Select standard installer).
   - *If Npcap is missing or you run without admin privileges, SPECTRE will automatically fall back to **Simulated (Mock) Mode** to stream realistic traffic so you can fully test dashboard metrics.*

---

### Step-by-Step Installation

1. **Install backend and frontend dependencies**:
   Run the root helper script:
   ```bash
   npm run install:all
   ```
   *(Alternatively: install backend dependencies with `pip install -r requirements.txt` and frontend with `npm install --prefix frontend`).*

2. **Run both servers (Next.js + FastAPI)**:
   In the root directory, execute:
   ```bash
   npm run dev
   ```
   This bootstrapper runs the Next.js app on `http://localhost:3000` and the uvicorn API server on `http://localhost:8000` concurrently with live reloading.

---

## Running with Live Networks (Windows / Linux)

For real-time captures to bind to raw sockets, the backend daemon must be execution-privileged:
- **Windows**: Right-click Terminal (CMD/PowerShell) and select **Run as Administrator**, then execute `npm run dev` or `uvicorn main:app`.
- **Linux**: Start the FastAPI server using `sudo`: `sudo uvicorn main:app --port 8000`.
