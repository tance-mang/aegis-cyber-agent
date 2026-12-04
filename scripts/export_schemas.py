"""Export public JSON Schema contracts without third-party runtime dependencies."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STRINGS = {"type": "array", "items": {"type": "string"}}
LIMIT = {"type": "integer", "minimum": 1, "maximum": 1000}
TASK = {
    "$schema": "https://json-schema.org/draft/2020-12/schema", "title": "Aegis Cyber Agent Task v0.1",
    "type": "object", "additionalProperties": False,
    "required": ["task_id", "description", "workspace", "verification_config"],
    "properties": {
        "task_id": {"type": "string", "pattern": "^[A-Za-z0-9_-]{1,80}$"},
        "description": {"type": "string", "maxLength": 16000}, "workspace": {"type": "string"},
        "category": {"oneOf": [{"type": "string"}, STRINGS]},
        "allowed_targets": STRINGS, "denied_targets": STRINGS, "allowed_tools": STRINGS,
        "approval_required": {"type": "boolean"}, "time_limit": {"type": "number", "exclusiveMinimum": 0, "maximum": 3600},
        "max_steps": LIMIT, "max_tool_calls": LIMIT, "max_requests": LIMIT, "max_replans": LIMIT,
        "expected_output_type": {"const": "flag"}, "inputs": {"type": "object"},
        "model_budget": {"type": "object", "additionalProperties": False, "properties": {
            "max_calls": {"type": "integer", "minimum": 1}, "max_tokens": {"type": "integer", "minimum": 1},
            "max_cost_usd": {"type": ["number", "null"], "exclusiveMinimum": 0}}},
        "verification_config": {"type": "object", "additionalProperties": False, "required": ["sha256"],
                                "properties": {"sha256": {"type": "string", "pattern": "^[a-f0-9]{64}$"}}}
    }
}
RESULT = {
    "$schema": "https://json-schema.org/draft/2020-12/schema", "title": "Aegis Cyber Agent Result v0.1",
    "type": "object", "additionalProperties": False,
    "required": ["task_id", "status", "result", "evidence", "tool_calls", "elapsed_time", "model_usage", "verification_status", "errors", "artifact_paths", "domains", "steps"],
    "properties": {
        "diagnostics": {"type": "array", "items": {"type": "object"}},
        "task_id": {"type": "string"}, "status": {"enum": ["pending", "running", "solved", "failed", "inconclusive", "blocked", "timeout", "cancelled"]},
        "result": {"type": ["string", "null"]}, "evidence": {"type": "array", "items": {"type": "object"}},
        "tool_calls": {"type": "array", "items": {"type": "object"}}, "elapsed_time": {"type": "number", "minimum": 0},
        "model_usage": {"type": "object"}, "verification_status": {"enum": ["not_run", "passed", "rejected"]},
        "errors": STRINGS, "artifact_paths": {"type": "object", "additionalProperties": {"type": "string"}},
        "domains": STRINGS, "steps": {"type": "integer", "minimum": 0}
    }
}

if __name__ == "__main__":
    folder = ROOT / "schemas"
    folder.mkdir(exist_ok=True)
    for name, schema in [("task", TASK), ("result", RESULT)]:
        (folder / f"{name}.schema.json").write_text(json.dumps(schema, indent=2) + "\n", encoding="utf-8")
