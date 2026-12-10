import argparse
from dataclasses import asdict
import json
import os
from pathlib import Path
import sys
import time

from .schema import Task
from .runtime import Agent
from .models import MockProvider, OpenAICompatibleProvider
from .domains import builtin_domains
from .benchmarks import benchmark, make_task, local_server
from .evaluation import generate_suite, compare_suite
from .research import cli as research_cli

def build_parser():
    parser = argparse.ArgumentParser(prog="aegis-cyber-agent", description="Aegis Cyber Agent — bounded local security tasks")
    parser.add_argument("--version", action="version", version="0.2.0a1")
    sub = parser.add_subparsers(dest="command", required=True)
    research_cli.add_parser(sub)
    sub.add_parser("doctor", help="Inspect configuration without calling a model")
    sub.add_parser("domains", help="List built-in and discoverable plugins")
    suite = sub.add_parser("suite", help="Generate an immutable random comparison suite")
    suite.add_argument("directory")
    suite.add_argument("--rounds", type=int, default=1)
    compare = sub.add_parser("compare", help="Evaluate configured providers on exactly the same cases")
    compare.add_argument("suite")
    compare.add_argument("--profiles", required=True, help="JSON profile array; credentials are read from environment only")
    compare.add_argument("--output", default="runs")
    demo = sub.add_parser("generate", help="Generate fresh local challenge examples")
    demo.add_argument("directory")
    serve = sub.add_parser("serve", help="Serve only a generated Web challenge on loopback")
    serve.add_argument("task")
    serve.add_argument("--port", type=int, default=8765)
    for name in ["run", "benchmark"]:
        p = sub.add_parser(name)
        if name == "run":
            p.add_argument("task")
            p.add_argument("--approve", action="store_true", help="Approve scope in the reviewed task file")
            p.add_argument("--resume", help="Checkpoint path; re-observes inputs with cumulative budgets")
        else:
            p.add_argument("--rounds", type=int, default=2)
        p.add_argument("--output", default="runs")
        p.add_argument("--provider", choices=["mock", "openai-compatible"], default="mock")
        p.add_argument("--base-url")
        p.add_argument("--model")
        p.add_argument("--max-output-tokens", type=int, default=1024)
        p.add_argument("--timeout", type=float, default=30, help="Model request timeout in seconds")
        p.add_argument("--price-per-million", type=float, help="Conservative maximum of input/output USD rates")
        p.add_argument("--token-parameter", choices=["max_completion_tokens", "max_tokens"], default="max_completion_tokens")
        p.add_argument("--response-format", choices=["json_object", "text"], default="json_object")
        p.add_argument("--thinking", choices=["default", "enabled", "disabled"], default="default")
        p.add_argument("--trusted-plugin", action="append", default=[], help="Explicitly trust and load installed Python domain entry point")
    return parser

def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        if args.command == "research":
            result = research_cli.run(args)
        elif args.command == "suite":
            result = generate_suite(args.directory, args.rounds)
        elif args.command == "compare":
            result = compare_suite(args.suite, json.loads(Path(args.profiles).read_text(encoding="utf-8")), args.output)
        elif args.command == "doctor":
            result = {"python": sys.version.split()[0], "python_supported": sys.version_info >= (3, 11),
                      "mock_ready": True, "arbitrary_code_execution": "disabled",
                      "model_configured": bool(os.getenv("AEGIS_MODEL")),
                      "api_key_present": bool(os.getenv("AEGIS_API_KEY")),
                      "network_tools": "literal loopback HTTP only", "runtime_dependencies": "Python standard library",
                      "real_model_test": "not performed by doctor"}
        elif args.command == "domains":
            registry = builtin_domains()
            result = {"builtin": [asdict(p) for p in registry.plugins.values()], "discoverable": list(registry.discover())}
        elif args.command == "generate":
            root = Path(args.directory)
            if any((root / c / "task.json").exists() for c in ["crypto", "web", "forensics"]):
                raise ValueError("destination contains task files; choose a fresh directory")
            for category in ["crypto", "web", "forensics"]:
                make_task(root / category, category, task_id=category + "-demo")
            result = {"generated": str(root), "web_server": f"aegis-cyber-agent serve {root / 'web' / 'task.json'}"}
        elif args.command == "serve":
            task = Task.load(args.task)
            body = (Path(task.workspace) / "challenge.html").read_text(encoding="utf-8")
            with local_server(body, args.port) as base:
                print(base + "/challenge", flush=True)
                while True:
                    time.sleep(0.5)
        else:
            provider = MockProvider() if args.provider == "mock" else OpenAICompatibleProvider(
                base_url=args.base_url, model=args.model, max_output_tokens=args.max_output_tokens,
                price_per_million=args.price_per_million, token_parameter=args.token_parameter, timeout=args.timeout,
                response_format=args.response_format, thinking={"default": None, "enabled": True, "disabled": False}[args.thinking])
            registry = builtin_domains()
            for name in args.trusted_plugin:
                registry.load(name, trusted=True)
            if args.command == "run":
                result = Agent(provider, domains=registry).run(Task.load(args.task), args.output, approved=args.approve, resume=args.resume).to_dict()
            else:
                if args.trusted_plugin:
                    raise ValueError("benchmark uses built-in fixture domains; custom plugins are supported by run")
                result = benchmark(args.output, args.rounds, provider)
        print(json.dumps(result, indent=2, ensure_ascii=False))
        if args.command == "run":
            return 0 if result["status"] == "solved" else 2
        if args.command == "benchmark":
            return 0 if result["solved"] == result["total"] else 2
        if args.command == "compare":
            return 0 if all(p["status"] == "executed" and not p["failures"] for p in result["profiles"].values()) else 2
        return 0
    except KeyboardInterrupt:
        print("Cancelled", file=sys.stderr)
        return 130
    except (ValueError, OSError, KeyError, TypeError) as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
