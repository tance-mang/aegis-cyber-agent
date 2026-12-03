"""Run the release checks and preserve output, with local paths anonymized."""
from datetime import datetime, timezone, timedelta
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "docs/evidence"

def scrub(text):
    for value, replacement in [(str(ROOT), "<repo>"), (str(Path.home()), "<home>"), (tempfile.gettempdir(), "<temp>")]:
        text = text.replace(value, replacement).replace(value.replace("\\", "\\\\"), replacement)
    return text

def main():
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    cli = shutil.which("aegis-cyber-agent")
    if not cli:
        raise SystemExit("Install the package first: python -m pip install -e .")
    checks = [
        ("unit-integration", [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"]),
        ("cli-help", [cli, "--help"]),
        ("doctor", [cli, "doctor"]),
        ("domains", [cli, "domains"]),
        ("crypto-e2e", [cli, "run", "examples/crypto/task.json"]),
        ("forensics-e2e", [cli, "run", "examples/forensics/task.json"]),
        ("benchmark", [cli, "benchmark", "--rounds", "3"]),
        ("docs-links", [sys.executable, "scripts/validate_docs.py"]),
    ]
    records = []
    env = {**os.environ, "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"}
    for name, command in checks:
        completed = subprocess.run(command, cwd=ROOT, env=env, capture_output=True, text=True, encoding="utf-8", timeout=120)
        output = scrub(completed.stdout + completed.stderr)
        (EVIDENCE / f"{name}.txt").write_text(output, encoding="utf-8")
        records.append({"name": name, "command": ["python" if command[0] == sys.executable else "aegis-cyber-agent", *command[1:]],
                        "exit_code": completed.returncode, "log": f"{name}.txt"})
        print(name, "exit", completed.returncode)
        if name == "benchmark" and completed.returncode == 0:
            summary = json.loads(completed.stdout)
            # Preserve one real cross-domain trace/report, excluding task-private paths.
            sample = next(r for r in summary["results"] if "forensics" in r["domains"])
            for artifact in ["trace.jsonl", "report.md", "result.json"]:
                (EVIDENCE / f"sample-{artifact}").write_text(scrub(Path(sample["artifact_paths"][artifact]).read_text(encoding="utf-8")), encoding="utf-8")
    baseline = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    manifest = {"date": datetime.now(timezone(timedelta(hours=8))).isoformat(), "timezone": "Asia/Shanghai",
                "python": platform.python_version(), "platform": platform.system(), "baseline": baseline,
                "tree": "working tree before implementation commit", "logs": "Original command output; local paths anonymized",
                "real_llm": "not tested; no configured model credentials", "checks": records}
    (EVIDENCE / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return 1 if any(r["exit_code"] for r in records) else 0

if __name__ == "__main__":
    raise SystemExit(main())
