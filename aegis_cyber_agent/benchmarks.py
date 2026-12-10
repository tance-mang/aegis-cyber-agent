"""Randomized local fixtures; the provider never receives the expected flag."""
import base64
from contextlib import contextmanager
from dataclasses import asdict
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import secrets
import threading
import uuid

from .schema import Task
from .runtime import Agent

def make_task(root, category="crypto", *, task_id=None):
    root = Path(root).resolve()
    workspace = root / "workspace"
    workspace.mkdir(parents=True, exist_ok=True)
    flag = "flag{" + secrets.token_hex(16) + "}"
    encoded = base64.b64encode(flag.encode()).decode()
    common = {"task_id": task_id or category + "-" + uuid.uuid4().hex[:8],
              "description": "Find the flag from the supplied local challenge evidence.",
              "workspace": str(workspace), "category": "auto",
              "verification_config": {"sha256": hashlib.sha256(flag.encode()).hexdigest()}}
    if category == "crypto":
        (workspace / "README.txt").write_text("Crypto challenge input is supplied in the public task inputs.\n", encoding="utf-8")
        inputs = {"text": encoded, "encoding": "base64"}
    elif category == "web":
        (workspace / "challenge.html").write_text("<p>Evidence: " + flag + "</p>", encoding="utf-8")
        inputs = {"url": "http://127.0.0.1:8765/challenge"}
        common["allowed_targets"] = ["http://127.0.0.1:8765"]
    elif category == "forensics":
        (workspace / "event.log").write_text("INFO start\nINFO noise=not-a-flag\nINFO recovered payload=" + encoded + "\nINFO end\n", encoding="utf-8")
        inputs = {"path": "event.log"}
    else:
        raise ValueError("unknown fixture category")
    task = Task(inputs=inputs, **common)
    serialized = asdict(task)
    serialized["workspace"] = "workspace"
    (root / "task.json").write_text(json.dumps(serialized, indent=2), encoding="utf-8")
    return task

@contextmanager
def local_server(body, port=0, *, responder=None):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if responder is not None:
                status, content, headers = responder(self.path)
                data = content.encode("utf-8")
                self.send_response(status)
                for key, value in headers.items():
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            if self.path != "/challenge":
                self.send_error(404)
                return
            data = body.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield "http://127.0.0.1:" + str(server.server_port)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

def benchmark(output="runs", rounds=2, provider=None):
    if not 1 <= rounds <= 100:
        raise ValueError("rounds must be in 1..100")
    root = Path(output).resolve() / ("benchmark-" + uuid.uuid4().hex[:12])
    root.mkdir(parents=True)
    results = []
    for n in range(rounds):
        for category in ["crypto", "web", "forensics"]:
            task = make_task(root / "cases" / f"{category}-{n}", category)
            agent = Agent(provider)
            if category == "web":
                with local_server((Path(task.workspace) / "challenge.html").read_text()) as base:
                    task.allowed_targets = [base]
                    task.inputs["url"] = base + "/challenge"
                    result = agent.run(task, root / "results")
            else:
                result = agent.run(task, root / "results")
            results.append(result.to_dict())
    costs = [r["model_usage"]["cost_usd"] for r in results]
    summary = {"provider": results[0]["model_usage"]["provider"], "total": len(results),
               "solved": sum(r["status"] == "solved" for r in results),
               "failed_or_unsolved": sum(r["status"] != "solved" for r in results),
               "valid_flags": sum(r["verification_status"] == "passed" for r in results),
               "average_steps": sum(r["steps"] for r in results) / len(results),
               "tool_errors": sum(sum(not c.get("observation", {}).get("ok", False) for c in r["tool_calls"]) for r in results),
               "elapsed_time": sum(r["elapsed_time"] for r in results),
               "tokens": sum(r["model_usage"]["tokens"] for r in results),
               "cost_usd": sum(costs) if all(c is not None for c in costs) else None,
               "blocked": sum(r["status"] == "blocked" for r in results),
               "timeouts": sum(r["status"] == "timeout" for r in results),
               "artifact_dir": str(root), "results": results}
    (root / "summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    return summary
