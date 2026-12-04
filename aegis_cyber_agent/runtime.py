"""Bounded observe/act/verify loop with program-enforced policy."""
from collections import Counter
from dataclasses import asdict
import hashlib
import hmac
import json
from pathlib import Path
import queue
import threading
import time
import uuid

from .schema import Result, Task
from .domains import builtin_domains
from .tools import builtin_tools, ToolContext, PolicyError
from .models import MockProvider, ModelError, BudgetError, validate_action
from .recording import Recorder
from .diagnostics import classify

class Cancelled(Exception):
    pass

def bounded_call(function, deadline, cancel):
    """Stop waiting at deadline/cancel. Builtins are read-only; threads aren't a sandbox."""
    results = queue.Queue(maxsize=1)
    def worker():
        try:
            results.put((True, function()))
        except Exception as exc:
            results.put((False, exc))
    threading.Thread(target=worker, daemon=True).start()
    while True:
        if cancel.is_set():
            raise Cancelled("cancel requested")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("task time limit exhausted")
        try:
            ok, value = results.get(timeout=min(0.05, remaining))
            if ok:
                return value
            raise value
        except queue.Empty:
            continue

class Agent:
    def __init__(self, provider=None, domains=None, tools=None):
        self.provider = provider or MockProvider()
        self.domains = domains or builtin_domains()
        self.tools = tools or builtin_tools()

    def run(self, task, output="runs", *, approved=False, cancel=None, resume=None):
        task = Task(**asdict(task))  # Revalidate mutable SDK input and isolate caller mutations.
        cancel = cancel or threading.Event()
        started = time.monotonic()
        result = Result(task.task_id, status="running")
        folder = Path(output).resolve() / (task.task_id + "-" + uuid.uuid4().hex[:12])
        if folder.is_relative_to(Path(task.workspace)):
            raise ValueError("output must be outside the task workspace")
        recorder = Recorder(folder, getattr(self.provider, "secrets", ()))
        history = []
        memory = {"completed_steps": [], "verified_facts": [], "rejected_hypotheses": [], "plan": "", "open_questions": [task.description], "failures": []}
        usage = {"provider": self.provider.name, "model": self.provider.model, "calls": 0, "tokens": 0,
                 "budget_tokens": 0, "estimated": False, "unreported_calls": 0, "cost_usd": None, "cost_upper_estimate_usd": None}
        previous_elapsed = 0
        context = ToolContext(task, started + task.time_limit)
        recorder.write("task.json", {**task.public(), "policy": {k: v for k, v in asdict(task).items() if k not in {"verification_config", "inputs", "workspace", "description"}}})
        recorder.event("start", task_id=task.task_id, provider=self.provider.name, model=self.provider.model)
        repeated = Counter()
        replans = 0
        prior_tool_calls = 0
        model_pending = False

        def diagnose(message, code=None):
            entry = {"step": result.steps, "code": code or classify(message), "message": recorder.clean(message)}
            result.diagnostics.append(entry)
            recorder.event("diagnostic", **entry)

        def checkpoint():
            recorder.write("checkpoint.json", {"task_fingerprint": task.fingerprint(), "status": result.status,
                "elapsed_time": previous_elapsed + time.monotonic() - started, "usage": usage, "steps": result.steps,
                "tool_calls": len(result.tool_calls) + prior_tool_calls, "requests": context.requests, "memory": memory,
                "replans": replans,
                "resume_policy": "fresh observations; retain cumulative budget; never replay actions"})

        try:
            if resume:
                saved = json.loads(Path(resume).read_text(encoding="utf-8"))
                if saved["task_fingerprint"] != task.fingerprint():
                    raise PolicyError("resume task or authorization changed; start a new reviewed task")
                if saved["status"] == "solved":
                    raise PolicyError("cannot resume an already solved task")
                if saved["usage"]["provider"] != self.provider.name or saved["usage"]["model"] != self.provider.model:
                    raise PolicyError("resume requires the same provider/model")
                usage.update(saved["usage"])
                previous_elapsed = saved["elapsed_time"]
                result.steps = saved["steps"]
                context.requests = saved["requests"]
                context.deadline -= previous_elapsed
                prior_tool_calls = saved["tool_calls"]
                replans = saved.get("replans", 0)
                # Do not trust stale observations: refresh read-only sources under current policy.
                memory["previous_run"] = saved["memory"]
                recorder.event("resume", policy="re-observe environment; cumulative budgets retained")
            else:
                prior_tool_calls = 0
            if task.approval_required and not approved:
                raise PolicyError("operator approval required; use --approve after reviewing task scope")
            plugins = self.domains.route(task)
            result.domains = [plugin.name for plugin in plugins]
            allowed = set(task.allowed_tools) & {name for plugin in plugins for name in plugin.required_tools}
            price = self.provider.price_per_million
            if task.model_budget.get("max_cost_usd") is not None and price is None:
                raise BudgetError("cost cap requires an explicit conservative per-million-token price")
            transient_failures = 0
            while result.steps < task.max_steps:
                if cancel.is_set():
                    raise Cancelled("cancel requested")
                if time.monotonic() >= context.deadline:
                    raise TimeoutError("task time limit exhausted")
                prompt = {"task": task.public(), "strategies": [p.task_handler(task) for p in plugins],
                          "tools": self.tools.catalog(allowed), "history": history, "memory": memory}
                reservation = self.provider.reservation(prompt)
                if usage["calls"] >= task.model_budget["max_calls"] or usage["budget_tokens"] + reservation > task.model_budget["max_tokens"]:
                    raise BudgetError("model call/token budget exhausted")
                cap = task.model_budget.get("max_cost_usd")
                if cap is not None and (usage["budget_tokens"] + reservation) * price / 1e6 > cap:
                    raise BudgetError("estimated cost budget exhausted")
                usage["calls"] += 1
                usage["budget_tokens"] += reservation
                result.steps += 1
                checkpoint()  # Reserve before request; failed requests may still be billable.
                try:
                    model_pending = True
                    reply = bounded_call(lambda: self.provider.next_action(prompt, min(getattr(self.provider, "timeout", 30), context.deadline - time.monotonic())), context.deadline, cancel)
                    model_pending = False
                    action = validate_action(reply.action)
                    tokens = reply.usage["tokens"]
                    if type(tokens) is not int or tokens < 0:
                        raise ModelError("invalid provider token usage")
                    usage["tokens"] += tokens
                    usage["budget_tokens"] += max(0, tokens - reservation)
                    usage["estimated"] |= reply.usage.get("estimated", True)
                    usage["reported_model"] = reply.model
                    if price is not None:
                        usage["cost_usd"] = usage["tokens"] * price / 1e6
                        usage["cost_upper_estimate_usd"] = usage["budget_tokens"] * price / 1e6
                    transient_failures = 0
                except ModelError as exc:
                    model_pending = False
                    diagnose(str(exc), exc.code)
                    if exc.usage:
                        usage["tokens"] += exc.usage["tokens"]
                        usage["budget_tokens"] += max(0, exc.usage["tokens"] - reservation)
                        usage["estimated"] |= exc.usage["estimated"]
                    else:
                        usage["unreported_calls"] += 1
                        usage["estimated"] = True
                    recorder.event("model_error", error=str(exc))
                    result.errors.append(str(exc))
                    transient_failures += 1
                    if exc.transient and transient_failures <= 2:
                        until = time.monotonic() + max(exc.retry_after, 0.1 * transient_failures)
                        while time.monotonic() < until:
                            if cancel.wait(min(0.05, max(0, until - time.monotonic()))):
                                raise Cancelled()
                            if time.monotonic() >= context.deadline:
                                raise TimeoutError()
                        checkpoint()
                        continue
                    if exc.code == "response_invalid" and replans < task.max_replans:
                        replans += 1
                        history.append({"action": {"type": "invalid_response"}, "observation": {"ok": False, "error": str(exc)}})
                        checkpoint()
                        continue
                    raise
                if time.monotonic() >= context.deadline:
                    raise TimeoutError("task time limit exhausted")
                if usage["budget_tokens"] > task.model_budget["max_tokens"]:
                    raise BudgetError("provider usage exceeded token reservation; execution stopped")
                if cap is not None and usage["budget_tokens"] * price / 1e6 > cap:
                    raise BudgetError("provider usage exceeded cost reservation; execution stopped")
                memory["plan"] = action.get("plan", "")
                recorder.event("action", step=result.steps, action=action, usage=usage)
                identity = json.dumps({k: v for k, v in action.items() if k != "plan"}, sort_keys=True)
                repeated[identity] += 1
                if repeated[identity] > 2:
                    result.status = "inconclusive"
                    result.errors.append("repeated action without progress")
                    break
                if action["type"] == "stop":
                    result.status = "inconclusive"
                    result.errors.append(action["reason"])
                    break
                if action["type"] == "submit":
                    candidate = action["candidate"]
                    digest_ok = hmac.compare_digest(hashlib.sha256(candidate.encode()).hexdigest(), task.verification_config["sha256"])
                    observed = any(candidate in json.dumps(item["data"], ensure_ascii=False) for item in result.evidence)
                    valid = digest_ok and observed and any(plugin.result_validator(candidate) for plugin in plugins)
                    result.verification_status = "passed" if valid else "rejected"
                    recorder.event("verification", passed=valid)
                    if valid:
                        result.status, result.result = "solved", candidate
                        memory["verified_facts"].append("Candidate passed independent SHA-256 verification")
                        memory["open_questions"] = []
                        break
                    memory["rejected_hypotheses"].append(candidate)
                    observation = {"ok": False, "error": "candidate rejected by independent verifier"}
                    diagnose(observation["error"])
                    replans += 1
                else:
                    if len(result.tool_calls) + prior_tool_calls >= task.max_tool_calls:
                        raise BudgetError("tool call budget exhausted")
                    name, arguments = action["tool"], action["arguments"]
                    if name not in allowed:
                        raise PolicyError("tool not allowed by selected domains and task")
                    call = {"step": result.steps, "tool": name, "arguments": arguments}
                    result.tool_calls.append(call)
                    checkpoint()
                    try:
                        data = bounded_call(lambda: self.tools.call(name, arguments, context), context.deadline, cancel)
                        data = recorder.clean(data)
                        observation = {"ok": True, "data": data}
                        result.evidence.append({"step": result.steps, "source": name, "data": data})
                        memory["completed_steps"].append({"step": result.steps, "tool": name})
                    except (PolicyError, TimeoutError, Cancelled):
                        raise
                    except Exception as exc:
                        observation = {"ok": False, "error": recorder.clean(f"{type(exc).__name__}: {exc}")}
                        result.errors.append(observation["error"])
                        memory["failures"].append(observation["error"])
                        diagnose(observation["error"], "tool_arguments" if isinstance(exc, (ValueError, TypeError)) else "tool_execution")
                        replans += 1
                    call["observation"] = observation
                recorder.event("observation", step=result.steps, observation=observation)
                history.append({"action": recorder.clean(action), "observation": observation})
                checkpoint()
                if replans >= task.max_replans:
                    result.status = "inconclusive"
                    result.errors.append("replanning budget exhausted")
                    break
            if result.status == "running":
                result.status = "inconclusive"
                result.errors.append("step budget exhausted")
        except (Cancelled, KeyboardInterrupt):
            result.status = "cancelled"
            result.errors.append("user cancelled task")
        except TimeoutError:
            result.status = "timeout"
            result.errors.append("task time limit exhausted")
        except (PolicyError, BudgetError) as exc:
            result.status = "blocked"
            result.errors.append(str(exc))
        except Exception as exc:
            result.status = "failed"
            result.errors.append(f"{type(exc).__name__}: {exc}")
        result.elapsed_time = round(previous_elapsed + time.monotonic() - started, 6)
        if model_pending:
            usage["unreported_calls"] += 1
            usage["estimated"] = True
        if self.provider.price_per_million is not None:
            usage["cost_usd"] = None if usage["unreported_calls"] else usage["tokens"] * self.provider.price_per_million / 1e6
            usage["cost_upper_estimate_usd"] = usage["budget_tokens"] * self.provider.price_per_million / 1e6
        result.model_usage = usage
        result.errors = recorder.clean(result.errors)
        for error in result.errors:
            if not any(error.endswith(item["message"]) for item in result.diagnostics):
                diagnose(error)
        result.evidence = recorder.clean(result.evidence)
        result.tool_calls = recorder.clean(result.tool_calls)
        recorder.event("finish", status=result.status, verification=result.verification_status)
        checkpoint()
        recorder.finish(result, memory)
        return result
