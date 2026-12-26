from fastapi import FastAPI, HTTPException, Depends, Request
from pydantic import BaseModel
from pathlib import Path
import subprocess
import logging
import winsound
import ctypes

# ---------------- CONFIG ----------------

BASE_DIR = Path("./workspace").resolve()
BASE_DIR.mkdir(parents=True, exist_ok=True)

API_KEY = "b7ade432-47ce-4fa0-8f96-3f712417b6e4"

LOG_FILE = BASE_DIR / "audit.log"

logging.basicConfig(
    filename=str(LOG_FILE),
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s"
)

# ---------------- SECURITY ----------------

def verify_key(request: Request):
    api_key = request.headers.get("x-api-key")
    if api_key != API_KEY:
        raise HTTPException(status_code=401, detail="Unauthorized")

# ---------------- FASTAPI ----------------

app = FastAPI(
    title="Workspace Automation API",
    version="1.0.0",
     servers=[
        {
            "url": "https://adam-streamlike-mayra.ngrok-free.dev",
            "description": "Public tunnel URL"
        }
    ]
)

# ---------------- MODELS ----------------

class PathModel(BaseModel):
    path: str

class WriteModel(BaseModel):
    path: str
    content: str

class ExecuteModel(BaseModel):
    path: str

class TerminalModel(BaseModel):
    command: str
    cwd: str = "."

# ---------------- HELPERS ----------------

def safe_path(relative_path: str) -> Path:
    target = (BASE_DIR / relative_path).resolve()
    if BASE_DIR not in target.parents and target != BASE_DIR:
        raise ValueError("Access outside workspace not allowed")
    return target

def notify(message):
    try:
        winsound.MessageBeep(winsound.MB_ICONEXCLAMATION)
        ctypes.windll.user32.MessageBoxW(0, message, "Notification", 0x40)
        winsound.MessageBeep(winsound.MB_OK)
    except:
        pass

# ---------------- ROUTES ----------------

@app.get("/")
def root():
    return {"status": "API running"}

@app.get("/privacy")
def privacy():
    return {
        "policy": "Local automation tool. No user data stored."
    }

@app.get("/list", dependencies=[Depends(verify_key)])
def list_files():
    items = []
    for p in BASE_DIR.rglob("*"):
        items.append({
            "path": str(p.relative_to(BASE_DIR)),
            "is_dir": p.is_dir()
        })
    return {"items": items}

@app.post("/create_file", dependencies=[Depends(verify_key)])
def create_file(data: PathModel):
    p = safe_path(data.path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.touch(exist_ok=True)
    logging.info(f"CREATE_FILE {data.path}")
    return {"status": "file created"}

@app.post("/create_folder", dependencies=[Depends(verify_key)])
def create_folder(data: PathModel):
    p = safe_path(data.path)
    p.mkdir(parents=True, exist_ok=True)
    logging.info(f"CREATE_FOLDER {data.path}")
    return {"status": "folder created"}

@app.post("/read", dependencies=[Depends(verify_key)])
def read_file(data: PathModel):
    p = safe_path(data.path)
    if not p.exists():
        return {"content": ""}
    return {"content": p.read_text(encoding="utf-8")}

@app.post("/write", dependencies=[Depends(verify_key)])
def write_file(data: WriteModel):
    p = safe_path(data.path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(data.content, encoding="utf-8")
    logging.info(f"WRITE {data.path}")
    return {"status": "written"}

@app.post("/delete", dependencies=[Depends(verify_key)])
def delete_file(data: PathModel):
    p = safe_path(data.path)
    if p.exists() and p.is_file():
        p.unlink()
        logging.info(f"DELETE {data.path}")
        return {"status": "deleted"}
    return {"status": "not found"}

@app.post("/execute", dependencies=[Depends(verify_key)])
def execute_script(data: ExecuteModel):
    p = safe_path(data.path)
    if not p.exists():
        return {"error": "file not found"}

    result = subprocess.run(
        ["python", str(p)],
        capture_output=True,
        text=True,
        cwd=str(BASE_DIR),
    timeout=10
    )

    logging.info(f"EXECUTE {data.path}")

    return {
        "stdout": result.stdout,
        "stderr": result.stderr,
        "returncode": result.returncode
    }

@app.post("/terminal", dependencies=[Depends(verify_key)])
def run_terminal(data: TerminalModel):
    cmd = data.command.strip()
    workdir = safe_path(data.cwd)

    blocked = ["shutdown", "format", "diskpart"]
    if any(b in cmd.lower() for b in blocked):
        return {"error": "dangerous command blocked"}

    approved = ctypes.windll.user32.MessageBoxW(
        0,
        f"Approve command?\n\n{cmd}\n\nWorking Dir:\n{workdir}",
        "Terminal Permission",
        0x04 | 0x20
    )

    if approved != 6:
        return {"status": "denied"}

    result = subprocess.run(
        cmd,
        shell=True,
        capture_output=True,
        text=True,
        cwd=str(workdir)
    )

    notify("Command Completed")

    return {
        "status": "executed",
        "stdout": result.stdout,
        "stderr": result.stderr,
        "returncode": result.returncode
    }

@app.get("/logs", dependencies=[Depends(verify_key)])
def get_logs():
    if LOG_FILE.exists():
        return {"logs": LOG_FILE.read_text()}
    return {"logs": ""}
