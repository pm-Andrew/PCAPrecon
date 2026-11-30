"""Development launcher for the combined FastAPI and Astro application."""

import subprocess
import sys
import time
import webbrowser
from pathlib import Path

import uvicorn


ROOT = Path(__file__).resolve().parent


def build_frontend():
    """Build Astro into frontend/dist before the web server starts."""
    frontend = ROOT / "frontend"
    subprocess.run(["npm", "run", "build"], cwd=frontend, check=True)


def main():
    # FastAPI can serve the static build directly once dist exists.
    dist = ROOT / "frontend" / "dist"
    if not dist.is_dir():
        build_frontend()

    import threading

    def open_browser():
        # Give Uvicorn a short interval to begin accepting requests.
        time.sleep(1)
        webbrowser.open("http://127.0.0.1:8000")

    thread = threading.Thread(
        target=open_browser,
        daemon=True,
    )
    thread.start()

    uvicorn.run(
        "backend.app:app",
        host="127.0.0.1",
        port=8000,
        log_level="info",
    )


if __name__ == "__main__":
    main()
