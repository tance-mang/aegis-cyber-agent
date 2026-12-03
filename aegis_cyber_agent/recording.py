"""Redacted append-only events and final artifacts."""
import json
import re
from pathlib import Path

SENSITIVE = re.compile(r"api.?key|authorization|cookie|password|secret|access.?token|refresh.?token", re.I)

def redact(value, secrets=()):
    if isinstance(value, dict):
        return {k: "[REDACTED]" if SENSITIVE.search(k) else redact(v, secrets) for k, v in value.items()}
    if isinstance(value, list):
        return [redact(v, secrets) for v in value]
    if isinstance(value, str):
        for secret in secrets:
            if secret:
                value = value.replace(secret, "[REDACTED]")
        value = re.sub(r"(?im)\b(authorization|set-cookie|cookie)\s*[:=][^\r\n]*", r"\1: [REDACTED]", value)
        value = re.sub(r"(?i)\b(api[_-]?key|password|secret|access[_-]?token|refresh[_-]?token|token)\s*[:=]\s*[^\s,;]+", r"\1=[REDACTED]", value)
        value = re.sub(r"\bsk-[A-Za-z0-9_-]{8,}", "[REDACTED]", value)
        value = re.sub(r'(\"(?:api[_-]?key|password|secret|access[_-]?token|refresh[_-]?token|token|cookie|authorization)\"\s*:\s*)\"[^\"]*\"', r'\1"[REDACTED]"', value, flags=re.I)
    return value

class Recorder:
    def __init__(self, folder, secrets=()):
        self.folder = Path(folder)
        self.folder.mkdir(parents=True, exist_ok=False)
        self.secrets = secrets
        self.trace = self.folder / "trace.jsonl"
        self.trace.touch()

    def clean(self, value):
        return redact(value, self.secrets)

    def write(self, name, value):
        destination = self.folder / name
        temporary = destination.with_suffix(destination.suffix + ".tmp")
        temporary.write_text(json.dumps(self.clean(value), indent=2, ensure_ascii=False), encoding="utf-8")
        temporary.replace(destination)

    def event(self, kind, **data):
        with self.trace.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(self.clean({"event": kind, **data}), ensure_ascii=False) + "\n")

    def finish(self, result, memory):
        result.artifact_paths = {name: str(self.folder / name) for name in ["result.json", "report.md", "trace.jsonl", "checkpoint.json"]}
        clean = self.clean(result.to_dict())
        self.write("result.json", clean)
        report = ["# Aegis Cyber Agent 运行报告", "", f"任务：{result.task_id}", f"状态：{result.status}",
                  f"验证：{result.verification_status}", f"领域：{', '.join(result.domains)}", "",
                  "## 执行与证据", "```json", json.dumps(clean, ensure_ascii=False, indent=2), "```", "",
                  "## 任务记忆", "```json", json.dumps(self.clean(memory), ensure_ascii=False, indent=2), "```", "",
                  "## 下一步", "结果已验证，可复核 trace.jsonl。" if result.status == "solved" else "检查 errors 与最后的工具观察，修正任务或模型配置后重新运行。",
                  "", "Mock 是确定性流程演示；费用依据用户配置估算，未知时为 null。"]
        (self.folder / "report.md").write_text("\n".join(report), encoding="utf-8")
