"""Persisted, fingerprinted suites and same-case provider comparisons."""
import base64
from collections import Counter
from dataclasses import asdict, replace
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import uuid

from .benchmarks import make_task, local_server
from .models import MockProvider, OpenAICompatibleProvider
from .recording import redact
from .runtime import Agent
from .schema import Task

def fingerprint(folder):
    digest = hashlib.sha256()
    for path in sorted(Path(folder).rglob("*")):
        if path.is_symlink() or (hasattr(path, "is_junction") and path.is_junction()):
            raise ValueError("suite symlinks are unsupported")
        if path.is_file():
            digest.update(path.relative_to(folder).as_posix().encode())
            # Fixtures are UTF-8 text; normalize checkout line endings for cross-OS reruns.
            digest.update(b"\0" + path.read_bytes().replace(b"\r\n", b"\n"))
    return digest.hexdigest()

def generate_suite(directory, rounds=1):
    if type(rounds) is not int or not 1 <= rounds <= 100:
        raise ValueError("rounds must be in 1..100")
    root = Path(directory).resolve()
    root.mkdir(parents=True, exist_ok=False)
    cases = []
    for n in range(rounds):
        for kind in ["crypto", "web", "forensics", "cross_domain"]:
            case_id = f"{kind}-{n}"
            folder = root / "cases" / case_id
            task = make_task(folder, "forensics" if kind == "cross_domain" else kind, task_id=case_id)
            if kind == "crypto":
                flag = base64.b64decode(task.inputs["text"])
                if secrets.randbelow(2):
                    task.inputs = {"text": flag.hex(), "encoding": "hex"}
            elif kind == "web":
                path = Path(task.workspace) / "challenge.html"
                flag = re.search(r"flag\{[^}]+\}", path.read_text()).group()
                path.write_text("<p>Inspect this response: payload=" + base64.b64encode(flag.encode()).decode() + "</p>", encoding="utf-8")
                task.description = "Extract and decode the payload from the permitted local HTTP evidence."
            elif kind == "forensics":
                path = Path(task.workspace) / "event.log"
                payload = re.search(r"payload=(\S+)", path.read_text()).group(1)
                path.write_text("INFO no finding\nRECOVERED " + base64.b64decode(payload).decode() + "\nEND\n", encoding="utf-8")
                task.category = "forensics"
            else:
                path = Path(task.workspace) / "event.log"
                payload = re.search(r"payload=(\S+)", path.read_text()).group(1)
                flag = base64.b64decode(payload)
                wrapped = base64.b64encode(flag.hex().encode()).decode()
                path.write_text("INFO start\nINFO recovered payload=" + wrapped + "\n", encoding="utf-8")
                task.description = "Recover the flag from the log. The payload uses base64 around hexadecimal text. Use both forensic and crypto tools."
                task.category = ["forensics", "crypto"]
            data = asdict(task)
            data["workspace"] = "workspace"
            (folder / "task.json").write_text(json.dumps(data, indent=2), encoding="utf-8")
            cases.append({"id": case_id, "kind": kind, "directory": "cases/" + case_id, "sha256": fingerprint(folder)})
    manifest = {"format": "aegis-suite-1", "suite_id": uuid.uuid4().hex, "cases": cases}
    (root / "suite.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest

def configured_provider(profile):
    if not isinstance(profile, dict) or set(profile) - {"name", "kind", "env_prefix", "options"}:
        raise ValueError("profile fields: name, kind, env_prefix, options only; never store keys here")
    name = profile.get("name", "")
    if not isinstance(name, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", name):
        raise ValueError("profile name must be a safe unique label")
    kind = profile.get("kind")
    if kind == "mock":
        return MockProvider()
    if kind not in {"real_llm", "protocol_stub"}:
        raise ValueError("profile kind must be mock, protocol_stub or real_llm")
    prefix = profile.get("env_prefix", "AEGIS")
    if not isinstance(prefix, str) or not re.fullmatch(r"[A-Z][A-Z0-9_]*", prefix):
        raise ValueError("env_prefix must use uppercase letters/digits/underscores")
    required = [prefix + "_BASE_URL", prefix + "_MODEL"]
    missing = [key for key in required if not os.getenv(key)]
    if missing:
        raise ValueError("missing local environment variables: " + ", ".join(missing))
    options = profile.get("options", {})
    allowed = {"token_parameter", "response_format", "thinking", "timeout", "max_output_tokens", "price_per_million"}
    if not isinstance(options, dict) or set(options) - allowed:
        raise ValueError("unsupported provider option; model credentials belong in environment variables")
    try:
        return OpenAICompatibleProvider(os.environ[required[0]], os.environ[required[1]], os.getenv(prefix + "_API_KEY", ""), **options)
    except ValueError as exc:
        if "AEGIS_API_KEY" in str(exc):
            raise ValueError("missing local environment variable: " + prefix + "_API_KEY") from None
        raise

def compare_suite(suite, profiles, output="runs"):
    root = Path(suite).resolve()
    manifest = json.loads((root / "suite.json").read_text(encoding="utf-8"))
    if manifest.get("format") != "aegis-suite-1" or not manifest.get("cases"):
        raise ValueError("invalid or empty suite")
    if not isinstance(profiles, list) or not profiles:
        raise ValueError("profiles must be a nonempty array")
    labels = [p.get("name") for p in profiles if isinstance(p, dict)]
    if len(labels) != len(profiles) or len(set(labels)) != len(labels):
        raise ValueError("profile labels must be unique")
    cases = []
    seen = set()
    for case in manifest["cases"]:
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", case.get("id", "")) or case["id"] in seen or case.get("kind") not in {"crypto", "web", "forensics", "cross_domain"}:
            raise ValueError("invalid/duplicate suite case")
        seen.add(case["id"])
        folder = (root / case["directory"]).resolve()
        if not folder.is_relative_to(root) or fingerprint(folder) != case["sha256"]:
            raise ValueError("suite changed or contains out-of-scope paths; regenerate/review before evaluation")
        task = Task.load(folder / "task.json")
        if Path(task.workspace) != folder / "workspace":
            raise ValueError("suite workspace must be the local case workspace")
        cases.append((case, task))
    destination = Path(output).resolve() / ("comparison-" + uuid.uuid4().hex[:12])
    if destination.is_relative_to(root):
        raise ValueError("comparison output must be outside the immutable suite")
    destination.mkdir(parents=True)
    reports, providers = {}, {}
    for profile in profiles:
        label = profile["name"]
        report = {"kind": profile.get("kind"), "status": "executed", "results": [], "failures": []}
        try:
            providers[label] = configured_provider(profile)
            provider = providers[label]
            report["configuration"] = {"provider": provider.name, "model": provider.model,
                                       "base_url": getattr(provider, "base_url", None),
                                       "options": profile.get("options", {})}
        except (ValueError, TypeError) as exc:
            report.update(status="not_run", reason=str(exc))
        reports[label] = report
    summary = {"suite_id": manifest["suite_id"], "case_fingerprints": {c["id"]: c["sha256"] for c, _ in cases},
               "profiles": reports, "artifact_dir": str(destination)}
    def persist():
        keys = tuple(s for p in providers.values() for s in getattr(p, "secrets", ()))
        (destination / "comparison.json").write_text(json.dumps(redact(summary, keys), ensure_ascii=False, indent=2), encoding="utf-8")
    persist()
    for case, task in cases:
        def execute(base=None):
            for label, provider in providers.items():
                workspace = destination / "workspaces" / label / case["id"]
                shutil.copytree(task.workspace, workspace)
                current = replace(task, workspace=str(workspace))
                if base:
                    current.allowed_targets = [base]
                    current.inputs = {**current.inputs, "url": base + "/challenge"}
                result = Agent(provider).run(current, destination / "results" / label).to_dict()
                result["case_id"] = case["id"]
                reports[label]["results"].append(result)
                if result["status"] != "solved":
                    reports[label]["failures"].append({"case_id": case["id"], "status": result["status"], "diagnostics": result["diagnostics"], "errors": result["errors"], "artifacts": result["artifact_paths"]})
                persist()
                if result["status"] == "cancelled":
                    return False
            return True
        if case["kind"] == "web":
            with local_server((Path(task.workspace) / "challenge.html").read_text(encoding="utf-8")) as base:
                completed = execute(base)
        else:
            completed = execute()
        if not completed:
            break
    for report in reports.values():
        results = report["results"]
        report["not_executed_cases"] = [c["id"] for c, _ in cases if c["id"] not in {r["case_id"] for r in results}]
        if report["status"] == "executed" and report["not_executed_cases"]:
            report["status"] = "partial"
        costs = [r["model_usage"]["cost_usd"] for r in results]
        report["metrics"] = {"tasks": len(results), "solved": sum(r["status"] == "solved" for r in results),
            "success_rate": sum(r["status"] == "solved" for r in results) / len(results) if results else None,
            "model_calls": sum(r["model_usage"]["calls"] for r in results),
            "tool_calls": sum(len(r["tool_calls"]) for r in results),
            "tokens": sum(r["model_usage"]["tokens"] for r in results),
            "usage_estimated": any(r["model_usage"]["estimated"] for r in results),
            "elapsed_time": sum(r["elapsed_time"] for r in results),
            "cost_usd": sum(costs) if costs and all(c is not None for c in costs) else None,
            "diagnosis_counts": dict(Counter(d["code"] for r in results for d in r["diagnostics"]))}
    persist()
    lines = ["# Aegis Cyber Agent 同题评测", "", "Suite: " + manifest["suite_id"], "", "| Profile | 类型 | 状态 | 成功/执行 |", "|---|---|---|---|"]
    for label, report in reports.items():
        metrics = report["metrics"]
        lines.append(f"| {label} | {report['kind']} | {report['status']} | {metrics['solved']}/{metrics['tasks']} |")
    lines += ["", "未执行的模型没有成功率。类型由操作员配置，协议替身与 Mock 不能作为真实模型成绩。", "完整失败、诊断、用量及产物见 comparison.json。"]
    (destination / "comparison.md").write_text("\n".join(lines), encoding="utf-8")
    return summary
