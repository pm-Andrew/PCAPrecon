"""FastAPI server for uploading captures and returning analysis reports."""

import tempfile
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.staticfiles import StaticFiles
from scapy.layers.http import HTTP
from scapy.layers.inet import TCP
from scapy.packet import bind_layers

from backend.analyzer import analyze, build_report


MAX_UPLOAD_SIZE = 100 * 1024 * 1024
ALLOWED_SUFFIXES = {".pcap", ".pcapng"}
DEFAULT_HTTP_PORTS = [80, 8080]

# Create the application once; route handlers share this object.
app = FastAPI(title="pcapRecon")


def configure_http_ports(ports):
    """Validate ports and teach Scapy to recognize HTTP traffic on them."""
    for port in ports:
        if not 1 <= port <= 65535:
            raise HTTPException(status_code=422, detail="HTTP ports must be between 1 and 65535")
        bind_layers(TCP, HTTP, sport=port)
        bind_layers(TCP, HTTP, dport=port)


@app.post("/analyze")
async def analyze_upload(
    file: UploadFile = File(...),
    http_ports: str = Form(""),
):
    """Validate an upload, analyze it in a temp file, and return a report."""
    # Restrict extensions before Scapy sees untrusted input.
    suffix = Path(file.filename or "").suffix.lower()
    if suffix not in ALLOWED_SUFFIXES:
        raise HTTPException(status_code=415, detail="Only .pcap and .pcapng files are accepted")

    ports = list(DEFAULT_HTTP_PORTS)
    if http_ports.strip():
        # The form supplies comma-separated ports; preserve only unique values.
        try:
            ports = [int(value.strip()) for value in http_ports.split(",") if value.strip()]
        except ValueError:
            raise HTTPException(status_code=422, detail="HTTP ports must be a comma-separated list of integers")
        ports = list(dict.fromkeys(ports))

    configure_http_ports(ports)
    temp_path = None
    try:
        # Stream the upload to disk and enforce the size limit while copying.
        with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as temp:
            temp_path = Path(temp.name)
            while True:
                chunk = await file.read(1024 * 1024)
                if not chunk:
                    break
                if temp.tell() + len(chunk) > MAX_UPLOAD_SIZE:
                    raise HTTPException(status_code=413, detail="Upload exceeds the 100 MB limit")
                temp.write(chunk)

        capture = analyze(temp_path)
        return build_report(file.filename or temp_path.name, capture)
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=422, detail=f"Failed to analyze capture: {exc}") from exc
    finally:
        # Always remove the temporary capture and close the uploaded file.
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)
        await file.close()


dist_dir = Path(__file__).resolve().parent.parent / "frontend" / "dist"
if dist_dir.is_dir():
    # Serve the compiled Astro site on the same origin as the API.
    app.mount("/", StaticFiles(directory=dist_dir, html=True), name="frontend")
