# PCAP Recon

A local tool that uses [Scapy](https://scapy.net/) to inspect a `.pcap` or `.pcapng` capture and report what it contains, organized by OSI layer. It runs entirely on your machine. Captures are never uploaded anywhere.

## What It Reports

| Layer | Section      | Contents                                 |
| ----- | ------------ | ---------------------------------------- |
| 1     | Physical     | Capture link type, pcapng interface info |
| 2     | Data Link    | MAC addresses and vendors                |
| 3     | Network      | IPv4 and IPv6 addresses                  |
| 4     | Transport    | TCP and UDP ports                        |
| 5     | Session      | TCP sessions                             |
| 6     | Presentation | GZIP decompression, TLS detection        |
| 7     | Application  | Decoded HTTP requests and responses      |

GZIP handling reassembles captured TCP payloads, including multi-packet and chunked responses, then decompresses gzip-encoded HTTP bodies.

## Script

The command-line script works today.

### Install

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install scapy
```

Run the following commands from the repository root with this virtual
environment active.

### Run

Pass the capture file path as an argument:

```bash
python3 pcapRecon.py path/to/capture.pcapng
```

To dissect HTTP on ports other than 80 and 8080:

```bash
python3 pcapRecon.py path/to/capture.pcapng --http-ports 8000 8443
```

### Output

The report is saved in the current folder, named after the scanned file:

```
capture.pcapng  ->  pcapRecon_capture.txt
```

## Web App

The local web app starts a browser page at `localhost`, where one capture can be uploaded and read in the **OSI Report** or **Security** tab.

- Choose the OSI Report or Security tab before selecting a capture; each tab has its own file picker and Analyze action
- The OSI Report tab preserves the existing seven-layer report
- The Security tab groups scans by OSI layer; Layer 2 includes ARP poisoning detection and other layers are marked Coming soon
- Each tab has independent text and JSON downloads; the Security tab runs its own ARP analysis
- ARP findings are heuristic indicators, not definitive proof of an attack; review alerts and verify suspected owners against trusted network information
- Download the report as `.txt` (`pcapRecon_[file scanned].txt`) or JSON
- Temp files are deleted after analysis

### Stack

- **Backend:** Python, Scapy, FastAPI, Uvicorn
- **Frontend:** Astro (static) with plain TypeScript
- **Serving:** FastAPI serves the built frontend as one process

### Run the Web App

You need Python 3.10 or later and Node.js 22.23.4 or later (which includes npm).
The commands below are for macOS/Linux. Run them from the repository root after
cloning or downloading the project:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
cd frontend
npm ci
cd ..
```

For development, start the backend and Astro frontend in two terminals. In
Terminal 1, from the repository root:

```bash
source .venv/bin/activate
python -m uvicorn backend.app:app --reload --host 127.0.0.1 --port 8000
```

In Terminal 2, from the repository root:

```bash
cd frontend
npm run dev
```

Open `http://127.0.0.1:4321` for the Astro page. It proxies analysis requests
to the FastAPI backend on port 8000.

On Windows PowerShell, create and activate the virtual environment with
`py -m venv .venv` and `.\.venv\Scripts\Activate.ps1`; then use the same pip,
Uvicorn, and npm commands above.

To run the built app as a single process instead of using the development
servers, run `python run.py` from the repository root with the virtual
environment active. The launcher builds the Astro site if `frontend/dist` does
not exist, then serves the app at `http://127.0.0.1:8000`.

### Layout

```
backend/        FastAPI app and Scapy analysis
frontend/       Astro project
tests/          pytest with synthetic pcaps
run.py          starts the server and opens the browser
```

See `PLAN.md` for the full plan.

## Security

Capture files are untrusted input. Content from a capture is always displayed as plain text, never rendered as HTML.

## Acknowledgements and Thanks

AI was used to merge refactored Scapy Python scripts from CBAS 321 - Enterprise Networking Foundation taught by Tyler Much and created by [Qeeqbox](https://github.com/qeeqbox)
