import base64
from dataclasses import replace
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from aegis_cyber_agent import Agent
from aegis_cyber_agent.benchmarks import make_task
from aegis_cyber_agent.evaluation import generate_suite, compare_suite, configured_provider
from aegis_cyber_agent.models import OpenAICompatibleProvider, ModelError
from test_agent import Scripted, tool
from test_protocol import api_server, completion

class ReliabilityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.task = make_task(self.root / "case")

    def tearDown(self):
        self.temp.cleanup()

    def test_diagnostics_for_all_required_failures(self):
        scenarios = [
            (replace(self.task, category="unknown"), None, "domain_routing"),
            (self.task, Scripted([tool("shell", command="unused")]), "tool_selection"),
            (self.task, Scripted([tool("decode", wrong="arg"), {"type": "stop", "reason": "stop"}]), "tool_arguments"),
            (self.task, Scripted([tool("calculate", expression="1+1")] * 3), "repeated_action"),
            (self.task, Scripted([{"type": "submit", "candidate": "flag{wrong}"}, {"type": "stop", "reason": "stop"}]), "evidence_conflict"),
            (replace(self.task, max_steps=1), None, "execution_budget"),
        ]
        for task, provider, code in scenarios:
            with self.subTest(code=code):
                result = Agent(provider).run(task, self.root / "runs")
                self.assertIn(code, [d["code"] for d in result.diagnostics])
                self.assertIn('"event": "diagnostic"', Path(result.artifact_paths["trace.jsonl"]).read_text())

    def test_invalid_action_replans_and_accounts_for_usage(self):
        count = 0
        def responder(payload):
            nonlocal count
            count += 1
            context = json.loads(payload["messages"][1]["content"])
            if count == 1:
                return 200, completion({"type": "nonsense"})
            if count == 2:
                self.assertFalse(context["history"][-1]["observation"]["ok"])
                return 200, completion(tool("decode", **self.task.inputs))
            return 200, completion({"type": "submit", "candidate": context["history"][-1]["observation"]["data"]})
        with api_server(responder) as (url, _):
            result = Agent(OpenAICompatibleProvider(url, "stub")).run(self.task, self.root / "runs")
        self.assertEqual(result.status, "solved")
        self.assertEqual(result.model_usage["tokens"], 369)
        self.assertIn("response_invalid", [d["code"] for d in result.diagnostics])

    def test_replanning_has_finite_limit(self):
        result = Agent(Scripted([tool("decode", wrong=str(i)) for i in range(10)])).run(replace(self.task, max_replans=2), self.root / "runs")
        self.assertEqual(result.status, "inconclusive")
        self.assertEqual(len(result.tool_calls), 2)

    def test_content_blocks_fences_and_missing_total(self):
        data = completion({"type": "stop", "reason": "test"})
        text = data["choices"][0]["message"]["content"]
        data["choices"][0]["message"]["content"] = [{"type": "text", "text": "```json\n" + text + "\n```"}]
        data["usage"] = {"prompt_tokens": 20, "completion_tokens": 10}
        with api_server(lambda _: (200, data)) as (url, requests):
            reply = OpenAICompatibleProvider(url, "stub", response_format="text", thinking=False).next_action({}, 2)
        self.assertEqual(reply.usage["tokens"], 30)
        self.assertNotIn("response_format", requests[0])
        self.assertIs(requests[0]["enable_thinking"], False)

    def test_null_empty_nonobject_and_truncated_responses(self):
        for value in [None, [], {"choices": [None]}, {"choices": [{"finish_reason": "stop", "message": None}]}, completion({"type": "stop", "reason": "x"})]:
            if isinstance(value, dict) and "usage" in value:
                value["choices"][0]["finish_reason"] = "length"
            with self.subTest(value=value), api_server(lambda _: (200, value)) as (url, _):
                with self.assertRaises(ModelError) as caught:
                    OpenAICompatibleProvider(url, "stub").next_action({}, 2)
                self.assertIn(caught.exception.code, ["response_invalid", "model_truncated"])

    def test_missing_config_is_not_run_not_zero_success(self):
        generate_suite(self.root / "suite")
        with patch.dict(os.environ, {}, clear=True):
            report = compare_suite(self.root / "suite", [{"name": "real", "kind": "real_llm"}], self.root / "runs")
        entry = report["profiles"]["real"]
        self.assertEqual(entry["status"], "not_run")
        self.assertIsNone(entry["metrics"]["success_rate"])
        self.assertEqual(len(entry["not_executed_cases"]), 4)

    def test_same_cases_and_failure_retention(self):
        manifest = generate_suite(self.root / "suite", 2)
        report = compare_suite(self.root / "suite", [{"name": "a", "kind": "mock"}, {"name": "b", "kind": "mock"}], self.root / "runs")
        a, b = report["profiles"]["a"], report["profiles"]["b"]
        self.assertEqual(len(manifest["cases"]), 8)
        self.assertEqual(a["metrics"]["solved"], 8)
        self.assertEqual(len(a["failures"]), 0)
        self.assertEqual([r["result"] for r in a["results"]], [r["result"] for r in b["results"]])
        self.assertEqual(a["metrics"]["success_rate"], 1)
        with patch("aegis_cyber_agent.evaluation.configured_provider", return_value=Scripted([{"type": "stop", "reason": "controlled failure"}] * 8)):
            failed = compare_suite(self.root / "suite", [{"name": "failure", "kind": "mock"}], self.root / "runs")
        self.assertEqual(len(failed["profiles"]["failure"]["failures"]), 8)
        for item in failed["profiles"]["failure"]["failures"]:
            self.assertTrue(Path(item["artifacts"]["trace.jsonl"]).exists())

    def test_changed_suite_rejected(self):
        generate_suite(self.root / "suite")
        (self.root / "suite/cases/web-0/workspace/challenge.html").write_text("modified")
        with self.assertRaises(ValueError):
            compare_suite(self.root / "suite", [{"name": "mock", "kind": "mock"}], self.root / "runs")

    def test_suite_fingerprints_survive_checkout_line_endings(self):
        from aegis_cyber_agent.evaluation import fingerprint
        manifest = generate_suite(self.root / "suite")
        case = manifest["cases"][0]
        folder = self.root / "suite" / case["directory"]
        for path in folder.rglob("*"):
            if path.is_file():
                path.write_bytes(path.read_bytes().replace(b"\r\n", b"\n"))
        self.assertEqual(fingerprint(folder), case["sha256"])

    def test_protocol_stub_can_solve_unseen_cross_domain(self):
        generate_suite(self.root / "suite")
        def responder(payload):
            context = json.loads(payload["messages"][1]["content"])
            from aegis_cyber_agent.models import MockProvider
            action = MockProvider().next_action(context, 1).action
            if action["type"] == "stop" and context["history"]:
                data = context["history"][-1]["observation"].get("data")
                if isinstance(data, str) and all(c in "0123456789abcdef" for c in data):
                    action = tool("decode", text=data, encoding="hex")
            self.assertNotIn("verification_config", json.dumps(context))
            return 200, completion(action)
        with api_server(responder) as (url, _), patch.dict(os.environ, {"STUB_BASE_URL": url, "STUB_MODEL": "local-protocol-double"}):
            report = compare_suite(self.root / "suite", [{"name": "stub", "kind": "protocol_stub", "env_prefix": "STUB"}], self.root / "runs")
        self.assertEqual(report["profiles"]["stub"]["metrics"]["solved"], 4)
        self.assertEqual(report["profiles"]["stub"]["kind"], "protocol_stub")

    def test_profiles_do_not_accept_inline_secrets(self):
        with self.assertRaises(ValueError):
            configured_provider({"name": "real", "kind": "real_llm", "api_key": "never-store"})

    def test_repeated_resume_retains_all_tool_calls(self):
        task = replace(self.task, max_tool_calls=3)
        action = tool("calculate", expression="1+1")
        stop = {"type": "stop", "reason": "checkpoint"}
        first = Agent(Scripted([action, action, stop])).run(task, self.root / "runs")
        second = Agent(Scripted([action, stop])).run(task, self.root / "runs", resume=first.artifact_paths["checkpoint.json"])
        third = Agent(Scripted([action])).run(task, self.root / "runs", resume=second.artifact_paths["checkpoint.json"])
        self.assertEqual(third.status, "blocked")
        self.assertEqual(len(third.tool_calls), 0)

    def test_token_and_time_diagnostics(self):
        from aegis_cyber_agent.models import MockProvider
        import time
        class Large(MockProvider):
            def reservation(self, context):
                return 999999
        result = Agent(Large()).run(self.task, self.root / "runs")
        self.assertIn("token_budget", [d["code"] for d in result.diagnostics])
        class Slow(MockProvider):
            def next_action(self, context, timeout):
                time.sleep(.2)
                return super().next_action(context, timeout)
        result = Agent(Slow()).run(replace(self.task, time_limit=.05), self.root / "runs")
        self.assertIn("time_budget", [d["code"] for d in result.diagnostics])
        self.assertEqual(result.model_usage["unreported_calls"], 1)
        self.assertIsNone(result.model_usage["cost_usd"])
        time.sleep(.21)

if __name__ == "__main__":
    unittest.main()
