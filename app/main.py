import base64
import json
import os
import re
import secrets
import time
from pathlib import Path
from typing import Optional
from fastapi import FastAPI, HTTPException, Query, Request, Response, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from app.core.classifier import classify_input
from app.core.orchestrator import run_unified_search
from app.core.plugin_loader import discover_plugins, get_plugin, list_plugins
from app.core.runner import execute_tool_process
from app.core.schema import ReportRequest, ToolResult
from app.core.validators import sanitize_input, validate_input
from app.report.docx import generate_docx
from app.report.pdf import generate_pdf

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "app" / "static"
UPLOAD_DIR = BASE_DIR / "uploads"
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

app = FastAPI(
    title="OSINT Toolkit",
    description="A localhost-only, passive OSINT dashboard supporting English, Hindi, and Marathi.",
    version="0.1.0",
)

# Allow localhost by default, plus any Render/custom origins configured via environment
_allowed_origins = ["http://127.0.0.1:8000", "http://localhost:8000"]
_render_url = os.environ.get("RENDER_EXTERNAL_URL", "").strip().rstrip("/")
if _render_url and _render_url not in _allowed_origins:
    _allowed_origins.append(_render_url)
for _origin in os.environ.get("CORS_ORIGINS", "").split(","):
    _origin = _origin.strip().rstrip("/")
    if _origin and _origin not in _allowed_origins:
        _allowed_origins.append(_origin)

app.add_middleware(
    CORSMiddleware,
    allow_origins=_allowed_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)


@app.middleware("http")
async def optional_basic_auth(request: Request, call_next):
    """Enforce HTTP Basic Auth on hosted deployments when OSINT_AUTH_USER/PASS are set."""
    auth_user = os.environ.get("OSINT_AUTH_USER", "")
    auth_pass = os.environ.get("OSINT_AUTH_PASS", "")
    if not (auth_user and auth_pass) or request.url.path == "/api/health":
        return await call_next(request)

    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Basic "):
        try:
            decoded = base64.b64decode(auth_header[6:].strip()).decode("utf-8")
            username, _, password = decoded.partition(":")
            if secrets.compare_digest(username, auth_user) and secrets.compare_digest(password, auth_pass):
                return await call_next(request)
        except Exception:
            pass

    return Response(
        status_code=401,
        content="Authentication required",
        headers={"WWW-Authenticate": 'Basic realm="OSINT Toolkit"'},
    )

# Mount static directory for UI, CSS, JS, fonts, and i18n JSONs
if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.on_event("startup")
async def startup_event():
    """Discover and register plugins on startup."""
    plugins = discover_plugins()
    print(f"[*] Discovered {len(plugins)} plugin(s): {', '.join(plugins.keys())}")


@app.get("/api/health")
async def health_check():
    """Health check endpoint for the OSINT Toolkit."""
    plugins = list_plugins()
    return {
        "status": "ok",
        "app": "OSINT Toolkit",
        "version": "0.1.0",
        "mode": "localhost-only",
        "plugins_count": len(plugins),
        "plugins": [p.id for p in plugins],
    }


@app.post("/api/upload")
async def upload_file(file: UploadFile = File(...)):
    """
    Accepts an uploaded image or document for file/metadata analysis (e.g. ExifTool).
    Saves file to local uploads/ directory and returns the absolute path.
    """
    try:
        clean_name = re.sub(r"[^a-zA-Z0-9_\.-]", "_", file.filename or "upload.jpg")
        timestamp = int(time.time())
        dest_filename = f"{timestamp}_{clean_name}"
        dest_path = UPLOAD_DIR / dest_filename

        contents = await file.read()
        if len(contents) > 25 * 1024 * 1024:  # 25MB limit
            raise HTTPException(status_code=400, detail="File too large (maximum size is 25MB).")

        dest_path.write_bytes(contents)
        return {
            "status": "ok",
            "filename": dest_filename,
            "filepath": str(dest_path.resolve()),
        }
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"File upload failed: {exc}")


@app.get("/api/tools")
async def get_tools():
    """Returns the list of all registered tools and their manifests."""
    manifests = list_plugins()
    return [m.model_dump() for m in manifests]


@app.get("/api/run/{tool_id}")
async def run_tool_sse(tool_id: str, input: str = Query(..., min_length=1, max_length=256)):
    """
    Executes a tool and streams live output via Server-Sent Events (SSE).
    Returns real-time logs and final structured findings.
    """
    plugin = get_plugin(tool_id)
    if not plugin:
        raise HTTPException(status_code=404, detail=f"Tool '{tool_id}' not found.")

    clean_input = sanitize_input(input)

    # Validate input based on manifest input_type
    is_valid, err_msg = validate_input(plugin.manifest.input_type, clean_input)
    if not is_valid:
        raise HTTPException(status_code=400, detail=err_msg)

    # Build safe argv command list
    cmd = plugin.build_command(clean_input)

    async def sse_stream():
        final_result = None
        async for event in execute_tool_process(
            cmd=cmd,
            tool_id=plugin.manifest.id,
            tool_name=plugin.manifest.name,
            user_input=clean_input,
            timeout_seconds=plugin.manifest.timeout_seconds,
        ):
            if event["type"] == "complete":
                final_result = event["data"]
                # Parse structured findings using adapter
                raw_text = final_result.get("raw", "")
                findings = plugin.parse_output(raw_text)
                final_result["findings"] = findings
                yield f"data: {json.dumps({'type': 'complete', 'data': final_result})}\n\n"
            else:
                yield f"data: {json.dumps(event)}\n\n"

    return StreamingResponse(
        sse_stream(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@app.get("/api/unified/classify")
async def classify_unified_target(
    input: str = Query(..., min_length=1, max_length=256),
    default_country: str = Query("IN", min_length=2, max_length=4),
    override_type: Optional[str] = Query(None),
):
    """Classifies any target string and returns the planned direct and safe-pivot tools."""
    clean_input = sanitize_input(input)
    plan = classify_input(
        raw_input=clean_input,
        default_country=default_country,
        override_type=override_type,
    )
    return plan.model_dump()


@app.get("/api/unified/run")
async def run_unified_sse(
    input: str = Query(..., min_length=1, max_length=256),
    default_country: str = Query("IN", min_length=2, max_length=4),
    override_type: Optional[str] = Query(None),
    strict: bool = Query(True),
):
    """
    Executes all matching passive OSINT tools concurrently (excluding ExifTool),
    applies strict verification and cross-tool aggregation, and streams SSE events.
    """
    clean_input = sanitize_input(input)

    async def sse_stream():
        async for event in run_unified_search(
            raw_input=clean_input,
            default_country=default_country,
            override_type=override_type,
            strict=strict,
        ):
            yield f"data: {json.dumps(event)}\n\n"

    return StreamingResponse(
        sse_stream(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@app.post("/api/report/pdf")
def export_report_pdf(request: ReportRequest):
    """Generates and returns an investigation report as a PDF."""
    try:
        pdf_bytes = generate_pdf(request)
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": "attachment; filename=osint_investigation_report.pdf"},
        )
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"PDF generation failed: {exc}")


@app.post("/api/report/docx")
def export_report_docx(request: ReportRequest):
    """Generates and returns an investigation report as a Word (.docx) document."""
    try:
        docx_bytes = generate_docx(request)
        return Response(
            content=docx_bytes,
            media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            headers={"Content-Disposition": "attachment; filename=osint_investigation_report.docx"},
        )
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Word export failed: {exc}")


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
