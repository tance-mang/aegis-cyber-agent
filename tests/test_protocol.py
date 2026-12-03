"""Local HTTP protocol doubles. These tests do not call a real LLM."""
import base64
from contextlib import contextmanager
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest

from aegis_cyber_agent import Agent
from aegis_cyber_agent.benchmarks import make_task
from aegis_cyber_agent.models import OpenAICompatibleProvider, ModelError
from aegis_cyber_agent.tools import builtin_tools, ToolContext, PolicyError

@contextmanager
def api_server(responder):
    requests = []
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            requests.append(payload)
            status, data = responder(payload)
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(data).encode())

        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", "http://192.0.2.1/never-visit")
            self.end_headers()

        def log_message(self, *args):
            pass
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield "http://127.0.0.1:" + str(server.server_port), requests
    finally:
        server.shutdown()
        server.server_close()
        thread.join(2)

def completion(action, usage=True):
    data = {"model": "protocol-double-v1", "choices": [{"finish_reason": "stop", "message": {"content": json.dumps(action)}}]}
    if usage:
        data["usage"] = {"total_tokens": 123}
    return data

class ProtocolTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.task = make_task(self.root / "case")

    def tearDown(self):
        self.temp.cleanup()

    def test_compatible_provider_real_transport_and_tool_loop(self):
        def responder(payload):
            context = json.loads(payload["messages"][1]["content"])
            if not context["history"]:
                action = {"type": "tool", "tool": "decode", "arguments": context["task"]["inputs"]}
            else:
                action = {"type": "submit", "candidate": context["history"][-1]["observation"]["data"]}
            return 200, completion(action)
        with api_server(responder) as (url, requests):
            provider = OpenAICompatibleProvider(url, "test-model", api_key="test-secret", price_per_million=2)
            result = Agent(provider).run(self.task, self.root / "runs")
        self.assertEqual(result.status, "solved")
        self.assertEqual(result.model_usage["tokens"], 246)
        self.assertEqual(result.model_usage["reported_model"], "protocol-double-v1")
        self.assertEqual(len(requests), 2)
        self.assertEqual(requests[0]["response_format"], {"type": "json_object"})
        self.assertIn("max_completion_tokens", requests[0])
        self.assertNotIn("verification_config", json.dumps(requests))
        self.assertNotIn("test-secret", Path(result.artifact_paths["trace.jsonl"]).read_text())

    def test_http_error_classification(self):
        for status, transient in [(401, False), (429, True), (503, True)]:
            with self.subTest(status=status), api_server(lambda payload: (status, {})) as (url, _):
                provider = OpenAICompatibleProvider(url, "test")
                with self.assertRaises(ModelError) as caught:
                    provider.next_action({}, 1)
                self.assertEqual(caught.exception.transient, transient)

    def test_invalid_response_stops_cleanly(self):
        with api_server(lambda payload: (200, {"choices": []})) as (url, _):
            result = Agent(OpenAICompatibleProvider(url, "test")).run(self.task, self.root / "runs")
        self.assertEqual(result.status, "failed")
        self.assertTrue(Path(result.artifact_paths["report.md"]).is_file())

    def test_missing_usage_is_estimated_and_legacy_token_parameter(self):
        with api_server(lambda payload: (200, completion({"type": "stop", "reason": "test"}, False))) as (url, requests):
            provider = OpenAICompatibleProvider(url, "test", token_parameter="max_tokens")
            reply = provider.next_action({}, 1)
        self.assertTrue(reply.usage["estimated"])
        self.assertGreater(reply.usage["tokens"], 0)
        self.assertIn("max_tokens", requests[0])

    def test_redirect_is_blocked(self):
        with api_server(lambda payload: (200, {})) as (url, _):
            task = replace(self.task, allowed_targets=[url])
            with self.assertRaises(PolicyError):
                builtin_tools().call("http_get", {"url": url}, ToolContext(task, time.monotonic() + 5))

    def test_unsupported_remote_http_endpoint(self):
        for url in ["http://example.com/v1", "https://user:password@example.com/v1", "https://example.com/v1?key=123"]:
            with self.subTest(url=url), self.assertRaises(ValueError):
                OpenAICompatibleProvider(url, "test", api_key="secret")

    def test_hardcoded_answer_without_evidence_rejected(self):
        from test_agent import Scripted
        answer = base64.b64decode(self.task.inputs["text"]).decode()
        provider = Scripted([{"type": "submit", "candidate": answer}, {"type": "stop", "reason": "no evidence"}])
        result = Agent(provider).run(self.task, self.root / "runs")
        self.assertEqual(result.verification_status, "rejected")

    def test_schema_fields_match_python_contract(self):
        from dataclasses import fields
        from aegis_cyber_agent.schema import Task, Result
        root = Path(__file__).resolve().parents[1]
        for name, model in [("task", Task), ("result", Result)]:
            schema = json.loads((root / "schemas" / f"{name}.schema.json").read_text())
            self.assertEqual(set(schema["properties"]), {f.name for f in fields(model)})

if __name__ == "__main__":
    unittest.main()
