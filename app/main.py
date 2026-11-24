from pathlib import Path
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "app" / "static"

app = FastAPI(
    title="OSINT Toolkit",
    description="A localhost-only, passive OSINT dashboard supporting English, Hindi, and Marathi.",
    version="0.1.0",
)

# Bind strictly to localhost / prevent external origins
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://127.0.0.1:8000", "http://localhost:8000"],
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)

# Mount static directory for UI, CSS, JS, fonts, and i18n JSONs
if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/api/health")
async def health_check():
    """Health check endpoint for the OSINT Toolkit."""
    return {
        "status": "ok",
        "app": "OSINT Toolkit",
        "version": "0.1.0",
        "mode": "localhost-only",
        "phase": "Phase 0 - Setup Complete",
    }


@app.get("/")
async def root():
    """Serve the root dashboard index page."""
    index_file = STATIC_DIR / "index.html"
    if index_file.exists():
        return FileResponse(index_file)
    return {
        "message": "Welcome to OSINT Toolkit API",
        "docs_url": "/docs",
        "health_url": "/api/health",
    }
