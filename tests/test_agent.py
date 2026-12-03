import base64
from dataclasses import asdict, replace
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from aegis_cyber_agent import Agent, Task
from aegis_cyber_agent.benchmarks import make_task, benchmark, local_server
from aegis_cyber_agent.domains import builtin_domains
from aegis_cyber_agent.models import MockProvider, ModelReply, ModelError, validate_action
from aegis_cyber_agent.tools import ToolContext, builtin_tools, PolicyError, origin
from aegis_cyber_agent.recording import redact

class Scripted(MockProvider):
    def __init__(self, actions):
        self.actions = iter(actions)
        self.contexts = []

    def next_action(self, context, timeout):
        self.contexts.append(context)
        action = next(self.actions)
        if isinstance(action, Exception):
            raise action
        return ModelReply(action, {"tokens": 0, "estimated": False}, self.model)

def tool(name, **args):
    return {"type": "tool", "tool": name, "arguments": args}

class AgentTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.task = make_task(self.root / "case")
        self.out = self.root / "runs"

    def tearDown(self):
        self.temp.cleanup()

    def run_task(self, task=None, provider=None, **kwargs):
        return Agent(provider).run(task or self.task, self.out, **kwargs)

    def test_randomized_unseen_tasks(self):
        flags = set()
        for n in range(8):
            task = make_task(self.root / str(n))
            result = self.run_task(task)
            self.assertEqual(result.status, "solved")
            self.assertEqual(hashlib.sha256(result.result.encode()).hexdigest(), task.verification_config["sha256"])
            flags.add(result.result)
        self.assertEqual(len(flags), 8)

    def test_cross_domain_forensics(self):
        result = self.run_task(make_task(self.root / "log", "forensics"))
        self.assertEqual(result.status, "solved")
        self.assertEqual(result.domains, ["forensics", "crypto"])
        self.assertEqual([c["tool"] for c in result.tool_calls], ["file_read", "extract", "decode"])

    def test_actual_http(self):
        task = make_task(self.root / "web", "web")
        with local_server((Path(task.workspace) / "challenge.html").read_text()) as url:
            task.allowed_targets = [url]
            task.inputs["url"] = url + "/challenge"
            result = self.run_task(task)
        self.assertEqual(result.status, "solved")
        self.assertEqual(result.evidence[0]["data"]["status"], 200)

    def test_wrong_flag_not_solved(self):
        provider = Scripted([{"type": "submit", "candidate": "flag{wrong}"}, {"type": "stop", "reason": "no evidence"}])
        result = self.run_task(provider=provider)
        self.assertEqual(result.status, "inconclusive")
        self.assertEqual(result.verification_status, "rejected")

    def test_no_answer_in_model_context(self):
        provider = Scripted([{"type": "stop", "reason": "inspect"}])
        self.run_task(provider=provider)
        text = json.dumps(provider.contexts)
        self.assertNotIn(self.task.verification_config["sha256"], text)
        self.assertNotIn("verification_config", text)
        self.assertNotIn(base64.b64decode(self.task.inputs["text"]).decode(), text)

    def test_tool_failure_then_replan(self):
        actions = [tool("decode", text="!!!", encoding="base64"), tool("decode", **self.task.inputs),
                   {"type": "submit", "candidate": base64.b64decode(self.task.inputs["text"]).decode()}]
        provider = Scripted(actions)
        result = self.run_task(provider=provider)
        self.assertEqual(result.status, "solved")
        self.assertFalse(provider.contexts[1]["history"][0]["observation"]["ok"])
        self.assertTrue(result.errors)

    def test_unknown_domain(self):
        self.assertEqual(self.run_task(replace(self.task, category="pwn")).status, "failed")

    def test_approval_gate(self):
        task = replace(self.task, approval_required=True)
        self.assertEqual(self.run_task(task).status, "blocked")
        self.assertEqual(self.run_task(task, approved=True).status, "solved")

    def test_tool_allowlist(self):
        result = self.run_task(replace(self.task, allowed_tools=["extract"]))
        self.assertEqual(result.status, "blocked")
        self.assertFalse(result.tool_calls)

    def test_call_budget(self):
        task = replace(self.task, model_budget={"max_calls": 1, "max_tokens": 100})
        result = self.run_task(task)
        self.assertEqual(result.status, "blocked")
        self.assertEqual(result.model_usage["calls"], 1)

    def test_token_reservation_blocks_before_call(self):
        class Expensive(MockProvider):
            def reservation(self, context):
                return 200
        result = self.run_task(replace(self.task, model_budget={"max_tokens": 100}), Expensive())
        self.assertEqual(result.status, "blocked")
        self.assertEqual(result.model_usage["calls"], 0)

    def test_cost_cap_unknown_and_known(self):
        class Unknown(MockProvider):
            price_per_million = None
        task = replace(self.task, model_budget={"max_cost_usd": 0.001})
        self.assertEqual(self.run_task(task, Unknown()).status, "blocked")
        class Expensive(Unknown):
            price_per_million = 100
            def reservation(self, context):
                return 1000
        self.assertEqual(self.run_task(task, Expensive()).status, "blocked")

    def test_tool_call_budget(self):
        task = make_task(self.root / "forensics", "forensics")
        result = self.run_task(replace(task, max_tool_calls=1))
        self.assertEqual(result.status, "blocked")
        self.assertEqual(len(result.tool_calls), 1)

    def test_step_budget(self):
        self.assertEqual(self.run_task(replace(self.task, max_steps=1)).status, "inconclusive")

    def test_repeated_actions_stop(self):
        action = tool("calculate", expression="1+1")
        result = self.run_task(provider=Scripted([action] * 5))
        self.assertEqual(result.status, "inconclusive")
        self.assertEqual(len(result.tool_calls), 2)

    def test_timeout_is_wall_clock_bounded(self):
        class Slow(MockProvider):
            def next_action(self, context, timeout):
                time.sleep(0.25)
                return super().next_action(context, timeout)
        result = self.run_task(replace(self.task, time_limit=0.05), Slow())
        self.assertEqual(result.status, "timeout")
        self.assertLess(result.elapsed_time, 0.2)
        time.sleep(0.26)

    def test_cancellation(self):
        cancel = threading.Event()
        cancel.set()
        self.assertEqual(self.run_task(cancel=cancel).status, "cancelled")

    def test_cancellation_while_model_is_running(self):
        class Slow(MockProvider):
            def next_action(self, context, timeout):
                time.sleep(0.2)
                return super().next_action(context, timeout)
        cancel = threading.Event()
        timer = threading.Timer(0.05, cancel.set)
        timer.start()
        result = self.run_task(provider=Slow(), cancel=cancel)
        timer.join()
        self.assertEqual(result.status, "cancelled")
        time.sleep(0.21)

    def test_transient_model_retries_are_limited(self):
        result = self.run_task(provider=Scripted([ModelError("unavailable", True)] * 4))
        self.assertEqual(result.status, "failed")
        self.assertEqual(result.model_usage["calls"], 3)

    def test_permanent_model_failure(self):
        result = self.run_task(provider=Scripted([ModelError("bad credentials")]))
        self.assertEqual(result.status, "failed")
        self.assertEqual(result.model_usage["calls"], 1)

    def test_failed_task_artifacts(self):
        result = self.run_task(provider=Scripted([ModelError("offline")]))
        for name in ["result.json", "report.md", "trace.jsonl", "checkpoint.json"]:
            self.assertTrue(Path(result.artifact_paths[name]).is_file())
        trace = Path(result.artifact_paths["trace.jsonl"]).read_text()
        self.assertIn('"event": "finish"', trace)

    def test_resume_refreshes_sources_and_preserves_budget(self):
        cancel = threading.Event()
        cancel.set()
        first = self.run_task(cancel=cancel)
        second = self.run_task(resume=first.artifact_paths["checkpoint.json"])
        self.assertEqual(second.status, "solved")
        self.assertEqual(second.model_usage["calls"], 2)
        changed = replace(self.task, allowed_tools=[])
        self.assertEqual(self.run_task(changed, resume=first.artifact_paths["checkpoint.json"]).status, "blocked")

    def test_resume_does_not_reset_exhausted_budget(self):
        task = replace(self.task, model_budget={"max_calls": 1})
        first = self.run_task(task)
        second = self.run_task(task, resume=first.artifact_paths["checkpoint.json"])
        self.assertEqual(second.status, "blocked")
        self.assertEqual(second.model_usage["calls"], 1)

    def test_output_cannot_be_read_by_tools(self):
        with self.assertRaises(ValueError):
            Agent().run(self.task, self.task.workspace)

    def test_task_load_and_verifier_separation(self):
        loaded = Task.load(self.root / "case" / "task.json")
        self.assertEqual(loaded.workspace, self.task.workspace)
        data = asdict(self.task)
        (Path(self.task.workspace) / "task.json").write_text(json.dumps(data))
        with self.assertRaises(ValueError):
            Task.load(Path(self.task.workspace) / "task.json")

    def test_task_validation_rejects_invalid_types(self):
        for change in [{"max_steps": True}, {"time_limit": float("nan")}, {"allowed_tools": "decode"},
                       {"approval_required": "no"}, {"verification_config": {"answer": "flag{x}"}},
                       {"model_budget": {"max_calls": 0}}, {"task_id": "../../escape"}]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                replace(self.task, **change)

    def test_redaction_in_all_artifacts(self):
        secret = "my-private-api-value"
        provider = Scripted([ModelError("Authorization: Bearer " + secret)])
        provider.secrets = (secret,)
        result = self.run_task(provider=provider)
        for path in Path(result.artifact_paths["result.json"]).parent.iterdir():
            self.assertNotIn(secret, path.read_text(encoding="utf-8"))
        self.assertNotIn(secret, json.dumps(result.to_dict()))

    def test_registry_and_external_example(self):
        registry = builtin_domains()
        source = Path(__file__).resolve().parents[1] / "examples/plugin/training_domain.py"
        spec = importlib.util.spec_from_file_location("training_domain", source)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        registry.register(module.create_plugin())
        task = replace(self.task, category="training")
        self.assertEqual(Agent(domains=registry).run(task, self.out).status, "solved")
        with self.assertRaises(ValueError):
            registry.register(module.create_plugin())
        with self.assertRaises(PermissionError):
            registry.load("anything")

    def test_entrypoint_discovery_and_explicit_load(self):
        from aegis_cyber_agent.domains import DomainPlugin
        class Entry:
            name = "custom"
            def load(self):
                return lambda: DomainPlugin("custom", "0.1", (), (), ("decode",), "read-only", "decode")
        registry = builtin_domains()
        with patch("aegis_cyber_agent.domains.entry_points", return_value=[Entry()]):
            self.assertIn("custom", registry.discover())
            registry.load("custom", trusted=True)
            self.assertIn("custom", registry.plugins)

    def test_benchmark_aggregation(self):
        summary = benchmark(self.out, rounds=1)
        self.assertEqual(summary["solved"], 3)
        self.assertEqual(summary["valid_flags"], 3)
        self.assertEqual(summary["tool_errors"], 0)

class ToolTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.task = make_task(self.root / "case", "forensics")
        self.context = ToolContext(self.task, time.monotonic() + 10)
        self.tools = builtin_tools()

    def tearDown(self):
        self.temp.cleanup()

    def test_path_traversal(self):
        (self.root / "secret.txt").write_text("secret")
        for path in ["../../secret.txt", str(self.root / "secret.txt"), "../task.json"]:
            with self.subTest(path=path), self.assertRaises(PolicyError):
                self.tools.call("file_read", {"path": path}, self.context)

    def test_symlink_escape(self):
        target = self.root / "secret.txt"
        target.write_text("secret")
        link = Path(self.task.workspace) / "link.txt"
        try:
            link.symlink_to(target)
        except OSError:
            self.skipTest("symlink creation not permitted on this host")
        with self.assertRaises(PolicyError):
            self.tools.call("file_read", {"path": "link.txt"}, self.context)

    def test_file_size(self):
        (Path(self.task.workspace) / "large.txt").write_text("x" * 32769)
        with self.assertRaises(ValueError):
            self.tools.call("file_read", {"path": "large.txt"}, self.context)

    def test_no_arbitrary_python(self):
        for expression in ["__import__('os').getcwd()", "2**100000", "[1]*100000000", "1<<9999", "10**12"]:
            with self.subTest(expression=expression), self.assertRaises(ValueError):
                self.tools.call("calculate", {"expression": expression}, self.context)
        self.assertEqual(self.tools.call("calculate", {"expression": "(12+8)*2//5"}, self.context), 8)

    def test_bad_tool_arguments(self):
        for args in [{"path": 42}, {"path": "event.log", "extra": "x"}, {}]:
            with self.assertRaises(ValueError):
                self.tools.call("file_read", args, self.context)

    def test_target_deny_and_allow(self):
        for url in ["http://example.com", "http://192.168.1.1", "file:///etc/passwd", "http://localhost", "http://127.0.0.1@evil.com"]:
            with self.subTest(url=url), self.assertRaises(PolicyError):
                origin(url)
        with self.assertRaises(PolicyError):
            self.tools.call("http_get", {"url": "http://127.0.0.1:12345"}, self.context)
        self.task.allowed_targets = ["http://127.0.0.1:12345"]
        self.task.denied_targets = ["http://127.0.0.1:12345"]
        with self.assertRaises(PolicyError):
            self.tools.call("http_get", {"url": "http://127.0.0.1:12345"}, self.context)

    def test_request_limit(self):
        with local_server("ok") as url:
            self.task.allowed_targets = [url]
            self.task.max_requests = 1
            self.tools.call("http_get", {"url": url + "/challenge"}, self.context)
            with self.assertRaises(PolicyError):
                self.tools.call("http_get", {"url": url + "/challenge"}, self.context)

    def test_redact_common_credentials(self):
        data = {"api_key": "foo", "text": "Cookie: session=abc\npassword=123 token=456\nAuthorization: Bearer abc"}
        cleaned = json.dumps(redact(data))
        for secret in ["foo", "abc", "123", "456"]:
            self.assertNotIn(secret, cleaned)

    def test_json_credentials_inside_text_are_redacted(self):
        text = '{"api_key": "private-value", "token": "other-value"}'
        cleaned = redact(text)
        self.assertNotIn("private-value", cleaned)
        self.assertNotIn("other-value", cleaned)

    def test_invalid_model_actions(self):
        for action in [None, [], {"type": "success"}, {"type": "submit", "candidate": 1}, {"type": "tool", "tool": "decode", "arguments": [], "shell": "x"}]:
            with self.assertRaises(ValueError):
                validate_action(action)

if __name__ == "__main__":
    unittest.main()
