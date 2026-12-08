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
python3 -m pip install scapy
```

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

The local web app starts a browser page at `localhost`, where one capture can be uploaded and read by OSI layer.

- Upload one `.pcap` or `.pcapng` file per run
- Each OSI layer shows as its own section
- Download the report as `.txt` (`pcapRecon_[file scanned].txt`) or JSON
- Temp files are deleted after analysis

### Stack

- **Backend:** Python, Scapy, FastAPI, Uvicorn
- **Frontend:** Astro (static) with plain TypeScript
- **Serving:** FastAPI serves the built frontend as one process

### Run the Web App

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r requirements.txt
cd frontend
npm install
cd ..
python3 run.py
```

The launcher builds the Astro frontend if needed, starts Uvicorn on port 8000, and opens the app in the browser.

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
