from typing import Any, Dict, Optional

from fastapi import FastAPI
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel

from human_responder import humanize_shield_response
from server import INDEX_PATH, LOG_FILE, _build_shield, read_audit_logs, run_web_benchmark
from promptshield.logger import ShieldLogger

app = FastAPI(title="PromptShield", version="1.0.0")


class PromptRequest(BaseModel):
    prompt: str
    input_mode: str = "block"
    risk_threshold: float = 0.70
    block_on_secret_leak: bool = True
    api_key: Optional[str] = None
    model_id: str = "gemini-2.5-flash"


class PolicyRequest(BaseModel):
    input_mode: str = "block"
    risk_threshold: float = 0.70
    block_on_secret_leak: bool = True


@app.get("/health")
def health() -> Dict[str, str]:
    return {"status": "ok", "engine": "python-promptshield-fastapi"}


@app.post("/api/check")
@app.post("/api/chat")
def check_prompt(req: PromptRequest) -> Dict[str, Any]:
    shield = _build_shield(req.model_dump(), LOG_FILE)
    res = shield.generate(req.prompt)
    return {
        "request_id": res.request_id,
        "action": res.action,
        "output": res.output,
        "humanized_output": humanize_shield_response(res),
        "reason": res.reason,
        "latency_ms": round(res.latency_ms, 3),
    }


@app.post("/api/benchmark")
def run_benchmark_api(req: PolicyRequest) -> Dict[str, Any]:
    return run_web_benchmark(req.model_dump())


@app.get("/api/stats")
def get_stats() -> Dict[str, int]:
    return ShieldLogger(str(LOG_FILE)).summarize()


@app.get("/api/logs")
def get_logs() -> Dict[str, Any]:
    return read_audit_logs()


@app.post("/api/logs/clear")
def clear_logs() -> Dict[str, bool]:
    LOG_FILE.unlink(missing_ok=True)
    return {"cleared": True}


@app.get("/api/logs/download")
def download_logs() -> PlainTextResponse:
    content = LOG_FILE.read_text(encoding="utf-8") if LOG_FILE.exists() else ""
    return PlainTextResponse(
        content=content,
        media_type="application/x-ndjson",
        headers={"Content-Disposition": 'attachment; filename="promptshield_audit.jsonl"'},
    )


@app.get("/", response_class=HTMLResponse)
def home() -> str:
    return INDEX_PATH.read_text(encoding="utf-8")
