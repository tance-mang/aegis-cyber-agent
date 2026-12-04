"""Validated task envelopes. Verification configuration never enters model context."""
from dataclasses import dataclass, field, asdict
from pathlib import Path
import hashlib
import json
import math
import re

STATUSES = ["pending", "running", "solved", "failed", "inconclusive", "blocked", "timeout", "cancelled"]

@dataclass
class Task:
    task_id: str
    description: str
    workspace: str
    category: str | list[str] = "auto"
    allowed_targets: list[str] = field(default_factory=list)
    denied_targets: list[str] = field(default_factory=list)
    allowed_tools: list[str] = field(default_factory=lambda: ["file_read", "decode", "extract", "calculate", "http_get"])
    approval_required: bool = False
    time_limit: float = 60
    max_steps: int = 16
    max_tool_calls: int = 12
    max_requests: int = 4
    max_replans: int = 3
    model_budget: dict = field(default_factory=lambda: {"max_calls": 16, "max_tokens": 32000})
    expected_output_type: str = "flag"
    verification_config: dict = field(default_factory=dict)
    inputs: dict = field(default_factory=dict)

    def __post_init__(self):
        if not isinstance(self.task_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", self.task_id):
            raise ValueError("task_id must be 1-80 letters, digits, underscores or hyphens")
        if not isinstance(self.description, str) or len(self.description) > 16000:
            raise ValueError("description must be a string of at most 16000 characters")
        if not isinstance(self.workspace, str) or not Path(self.workspace).is_dir():
            raise ValueError("workspace must be an existing directory")
        self.workspace = str(Path(self.workspace).resolve())
        for name in ["max_steps", "max_tool_calls", "max_requests", "max_replans"]:
            value = getattr(self, name)
            if type(value) is not int or not 1 <= value <= 1000:
                raise ValueError(f"{name} must be an integer in 1..1000")
        if type(self.time_limit) not in (int, float) or not math.isfinite(self.time_limit) or not 0 < self.time_limit <= 3600:
            raise ValueError("time_limit must be in (0,3600]")
        for name in ["allowed_targets", "denied_targets", "allowed_tools"]:
            values = getattr(self, name)
            if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
                raise ValueError(f"{name} must be a string array")
        if type(self.approval_required) is not bool:
            raise ValueError("approval_required must be boolean")
        if not (isinstance(self.category, str) or isinstance(self.category, list) and all(isinstance(c, str) for c in self.category)):
            raise ValueError("category must be a string or string array")
        if self.expected_output_type != "flag":
            raise ValueError("V0.1 supports expected_output_type=flag only")
        if not isinstance(self.inputs, dict) or len(json.dumps(self.inputs)) > 20000:
            raise ValueError("inputs must be a JSON object under 20KB")
        if not isinstance(self.model_budget, dict) or set(self.model_budget) - {"max_calls", "max_tokens", "max_cost_usd"}:
            raise ValueError("unknown model_budget fields")
        self.model_budget = {"max_calls": 16, "max_tokens": 32000, **self.model_budget}
        for key in ["max_calls", "max_tokens"]:
            if type(self.model_budget[key]) is not int or self.model_budget[key] <= 0:
                raise ValueError(f"{key} must be a positive integer")
        cost = self.model_budget.get("max_cost_usd")
        if cost is not None and (type(cost) not in (int, float) or not math.isfinite(cost) or cost <= 0):
            raise ValueError("max_cost_usd must be positive")
        if not isinstance(self.verification_config, dict) or set(self.verification_config) != {"sha256"} or not re.fullmatch(r"[a-f0-9]{64}", str(self.verification_config.get("sha256", ""))):
            raise ValueError("verification_config requires a lowercase SHA-256 digest only")

    @classmethod
    def load(cls, path):
        path = Path(path).resolve()
        data = json.loads(path.read_text(encoding="utf-8"))
        data["workspace"] = str((path.parent / data["workspace"]).resolve())
        task = cls(**data)
        if path.is_relative_to(Path(task.workspace)):
            raise ValueError("task/verification file must be outside the tool workspace")
        return task

    def public(self):
        return {"task_id": self.task_id, "description": self.description, "category": self.category,
                "inputs": self.inputs, "expected_output_type": self.expected_output_type}

    def fingerprint(self):
        return hashlib.sha256(json.dumps(asdict(self), sort_keys=True).encode()).hexdigest()

@dataclass
class Result:
    task_id: str
    status: str = "pending"
    result: str | None = None
    evidence: list = field(default_factory=list)
    tool_calls: list = field(default_factory=list)
    elapsed_time: float = 0
    model_usage: dict = field(default_factory=dict)
    verification_status: str = "not_run"
    errors: list = field(default_factory=list)
    artifact_paths: dict = field(default_factory=dict)
    domains: list = field(default_factory=list)
    steps: int = 0
    diagnostics: list = field(default_factory=list)

    def to_dict(self):
        return asdict(self)
