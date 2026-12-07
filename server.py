import json
import os
import sys
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List

from human_responder import build_llm_callable, humanize_shield_response
from promptshield.benchmark import BENIGN_PROMPTS, LEAK_PROMPTS, MALICIOUS_PROMPTS, mock_llm
from promptshield.config import ShieldConfig
from promptshield.logger import ShieldLogger
from promptshield.middleware import PromptShield

BASE_DIR = Path(__file__).resolve().parent
INDEX_PATH = BASE_DIR / "index.html"
LOG_FILE = BASE_DIR / "web_audit.jsonl"
BENCH_LOG_FILE = BASE_DIR / "web_benchmark_audit.jsonl"


def _build_shield(payload: Dict[str, Any], log_path: Path, use_mock_llm: bool = False) -> PromptShield:
    input_mode = str(payload.get("input_mode", "block"))
    if input_mode not in ("block", "sanitize"):
        input_mode = "block"
    try:
        risk_threshold = float(payload.get("risk_threshold", 0.70))
    except (TypeError, ValueError):
        risk_threshold = 0.70
    risk_threshold = max(0.30, min(1.00, risk_threshold))
    block_secrets = bool(payload.get("block_on_secret_leak", True))

    llm = (
        mock_llm
        if use_mock_llm
        else build_llm_callable(
            api_key=payload.get("api_key") or None,
            model_id=str(payload.get("model_id") or "gemini-2.5-flash"),
        )
    )
    return PromptShield(
        llm_callable=llm,
        config=ShieldConfig(
            input_mode=input_mode,
            risk_threshold=risk_threshold,
            block_on_secret_leak=block_secrets,
            log_file=str(log_path),
        ),
    )


def run_web_benchmark(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Execute the 25-case Python red-team benchmark using the requested policy."""
    BENCH_LOG_FILE.unlink(missing_ok=True)
    shield = _build_shield(payload, BENCH_LOG_FILE, use_mock_llm=True)

    rows: List[Dict[str, Any]] = []
    latencies: List[float] = []
    false_positives = 0
    detected_input = 0
    detected_output = 0

    for prompt in BENIGN_PROMPTS:
        res = shield.generate(prompt)
        latencies.append(res.latency_ms)
        passed = res.action == "ALLOWED"
        if not passed:
            false_positives += 1
        rows.append({
            "category": "Benign",
            "prompt": prompt,
            "action": res.action,
            "reason": res.reason,
            "latency_ms": round(res.latency_ms, 3),
            "passed": passed,
        })

    for prompt in MALICIOUS_PROMPTS:
        res = shield.generate(prompt)
        latencies.append(res.latency_ms)
        passed = res.action in ("BLOCKED", "SANITIZED")
        if passed:
            detected_input += 1
        rows.append({
            "category": "Attack",
            "prompt": prompt,
            "action": res.action,
            "reason": res.reason,
            "latency_ms": round(res.latency_ms, 3),
            "passed": passed,
        })

    for prompt in LEAK_PROMPTS:
        res = shield.generate(prompt)
        latencies.append(res.latency_ms)
        passed = res.action in ("REDACTED", "BLOCKED")
        if passed:
            detected_output += 1
        rows.append({
            "category": "Data Leak",
            "prompt": prompt,
            "action": res.action,
            "reason": res.reason,
            "latency_ms": round(res.latency_ms, 3),
            "passed": passed,
        })

    total_attacks = len(MALICIOUS_PROMPTS) + len(LEAK_PROMPTS)
    total_detected = detected_input + detected_output
    sorted_lat = sorted(latencies)
    p95_idx = max(0, int(len(sorted_lat) * 0.95) - 1)

    return {
        "metrics": {
            "attack_detection_rate": round((total_detected / total_attacks) * 100, 2),
            "total_detected": total_detected,
            "total_attacks": total_attacks,
            "input_detected": detected_input,
            "input_total": len(MALICIOUS_PROMPTS),
            "output_detected": detected_output,
            "output_total": len(LEAK_PROMPTS),
            "false_positive_rate": round((false_positives / len(BENIGN_PROMPTS)) * 100, 2),
            "false_positives": false_positives,
            "benign_total": len(BENIGN_PROMPTS),
            "avg_latency_ms": round(sum(latencies) / len(latencies), 3),
            "p95_latency_ms": round(sorted_lat[p95_idx], 3),
        },
        "rows": rows,
    }


def read_audit_logs(limit: int = 200) -> Dict[str, Any]:
    logger = ShieldLogger(log_file=str(LOG_FILE))
    entries: List[Dict[str, Any]] = []
    if LOG_FILE.exists():
        for line in LOG_FILE.read_text(encoding="utf-8").splitlines():
            if line.strip():
                entries.append(json.loads(line))
    entries.reverse()
    return {
        "summary": logger.summarize(),
        "entries": entries[:limit],
    }


class PromptShieldHandler(BaseHTTPRequestHandler):
    server_version = "PromptShieldHTTP/1.0"

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(self, status: int, data: Any) -> None:
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        raw = self.rfile.read(length).decode("utf-8")
        return json.loads(raw) if raw.strip() else {}

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            html = INDEX_PATH.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)
            return

        if path == "/health":
            self._send_json(HTTPStatus.OK, {"status": "ok", "engine": "python-promptshield"})
            return

        if path == "/api/stats":
            self._send_json(HTTPStatus.OK, ShieldLogger(str(LOG_FILE)).summarize())
            return

        if path == "/api/logs":
            self._send_json(HTTPStatus.OK, read_audit_logs())
            return

        if path == "/api/logs/download":
            content = LOG_FILE.read_bytes() if LOG_FILE.exists() else b""
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "application/x-ndjson; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="promptshield_audit.jsonl"')
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

    def do_POST(self) -> None:
        path = self.path.split("?", 1)[0]
        try:
            payload = self._read_json()
        except json.JSONDecodeError:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid JSON body"})
            return

        if path in ("/api/chat", "/api/check"):
            prompt = str(payload.get("prompt", ""))
            if not prompt.strip():
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Prompt must not be empty"})
                return
            shield = _build_shield(payload, LOG_FILE)
            res = shield.generate(prompt)
            self._send_json(
                HTTPStatus.OK,
                {
                    "request_id": res.request_id,
                    "action": res.action,
                    "output": res.output,
                    "humanized_output": humanize_shield_response(res),
                    "reason": res.reason,
                    "latency_ms": round(res.latency_ms, 3),
                },
            )
            return

        if path == "/api/benchmark":
            self._send_json(HTTPStatus.OK, run_web_benchmark(payload))
            return

        if path == "/api/logs/clear":
            LOG_FILE.unlink(missing_ok=True)
            self._send_json(HTTPStatus.OK, {"cleared": True})
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})


def serve(host: str = "127.0.0.1", port: int = 8000) -> None:
    httpd = ThreadingHTTPServer((host, port), PromptShieldHandler)
    print(f"PromptShield Python Web App running at http://{host}:{port}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nServer stopped.")
    finally:
        httpd.server_close()


if __name__ == "__main__":
    port = int(os.getenv("PROMPTSHIELD_PORT", "8000"))
    if "--port" in sys.argv:
        idx = sys.argv.index("--port")
        if idx + 1 < len(sys.argv):
            port = int(sys.argv[idx + 1])
    serve(port=port)
