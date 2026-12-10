from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import uuid

from .store import ResearchStore, STATES
from .importers import import_file
from .lab import research_lab, validate_local, reproduce
from .rules import read_rules, precheck
from .reports import analyze, generate_report

def add_parser(sub):
    parser = sub.add_parser("research", help="Offline finding, evidence, policy and report workflow")
    parser.add_argument("--db", default="runs/research.sqlite3")
    commands = parser.add_subparsers(dest="research_command", required=True)
    p = commands.add_parser("import")
    p.add_argument("file")
    p.add_argument("--format", required=True, choices=["nuclei", "http-json", "http-raw", "har"])
    commands.add_parser("list")
    for name in ["show", "analyze", "status", "reproduce", "rules", "report", "evidence"]:
        p = commands.add_parser(name)
        p.add_argument("finding_id")
        if name == "status":
            p.add_argument("state", choices=[v for v in STATES if v != "validated"])
            p.add_argument("--reason", required=True)
        if name in {"rules", "report"}:
            p.add_argument("--rules")
            p.add_argument("--as-of", help="ISO date for reproducible audits; defaults to current Asia/Shanghai date")
        if name == "report":
            p.add_argument("--output", default="runs/reports")
        if name == "evidence":
            p.add_argument("file", help="UTF-8 text evidence, <=64KiB; stored as unverified manual evidence")
    p = commands.add_parser("demo")
    p.add_argument("--output", default="runs")

def demo(output):
    root = Path(output).resolve() / ("research-demo-" + uuid.uuid4().hex[:10])
    root.mkdir(parents=True)
    with ResearchStore(root / "research.sqlite3") as store, research_lab() as lab:
        scan = root / "sample-nuclei.jsonl"
        observation = {"template-id": "aegis-local-html-injection", "matched-at": lab.base + "/vulnerable/search",
                       "info": {"name": "Local HTML reflection hypothesis", "severity": "medium"},
                       "type": "http", "demo_fixture": True}
        scan.write_text(json.dumps(observation) + "\n" + json.dumps(observation) + "\n", encoding="utf-8")
        imported = import_file(store, scan, "nuclei")
        finding_id = imported["finding_ids"][0]
        validation = validate_local(store, finding_id, lab)
        today = datetime.now(timezone(timedelta(hours=8))).date()
        rules = {"schema_version": 1, "project": "Built-in local demo; NOT a real bounty program",
                 "source": {"url": lab.base + "/demo-rules", "reviewed_at": today.isoformat(), "expires_at": (today + timedelta(days=1)).isoformat(), "provenance": "synthetic operator-authored fixture; not fetched"},
                 "allowed_targets": [lab.base], "denied_targets": [], "excluded_types": [], "accepted_types": ["html_injection"],
                 "reward_restrictions": ["This local demo offers no reward; no real program eligibility was checked"]}
        (root / "demo-rules.json").write_text(json.dumps(rules, indent=2), encoding="utf-8")
        report = generate_report(store, finding_id, root / "reports", rules, as_of=today)
        result = {"import": imported, "analysis": analyze(store, finding_id), "validation": validation,
                  "report": report, "database": str(root / "research.sqlite3"), "real_llm": "not_run", "scanner_execution": "not_run; imported synthetic fixture only"}
        (root / "demo-result.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
        return result

def run(args):
    if args.research_command == "demo":
        return demo(args.output)
    with ResearchStore(args.db) as store:
        command = args.research_command
        if command == "import":
            return import_file(store, args.file, args.format)
        if command == "list":
            return store.list()
        finding_id = args.finding_id
        if command == "show":
            return {"finding": store.get(finding_id), "evidence": store.evidence(finding_id), "history": store.history(finding_id)}
        if command == "analyze":
            return analyze(store, finding_id)
        if command == "status":
            with store.db:
                store.set_status(finding_id, args.state, args.reason)
            return store.get(finding_id)
        if command == "reproduce":
            return reproduce(store, finding_id)
        if command == "evidence":
            with Path(args.file).open("rb") as stream:
                data = stream.read(65537)
            if len(data) > 65536:
                raise ValueError("manual evidence exceeds 64KiB")
            with store.db:
                evidence_id = store.add_evidence(finding_id, "manual_unverified", {"filename": Path(args.file).name, "text": data.decode("utf-8")})
            return {"evidence_id": evidence_id, "finding_status": store.get(finding_id)["status"]}
        rules = read_rules(args.rules) if args.rules else None
        if command == "rules":
            return precheck(store, finding_id, rules, as_of=args.as_of)
        return generate_report(store, finding_id, args.output, rules, as_of=args.as_of)
