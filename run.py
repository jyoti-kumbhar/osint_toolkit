"""
OSINT Toolkit runner.
Starts the FastAPI application with Uvicorn on 127.0.0.1:8000 and opens the browser.
"""

import threading
import time
import webbrowser
import uvicorn

def open_browser():
    time.sleep(1.2)
    try:
        webbrowser.open("http://127.0.0.1:8000")
    except Exception:
        pass

if __name__ == "__main__":
    print("=" * 60)
    print("⚡ Starting OSINT Toolkit Dashboard on http://127.0.0.1:8000")
    print("   Opening your web browser automatically...")
    print("=" * 60)
    threading.Thread(target=open_browser, daemon=True).start()
    uvicorn.run("app.main:app", host="127.0.0.1", port=8000, reload=False)
