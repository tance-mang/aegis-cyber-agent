"""Finite, read-only tools. No eval, shell, arbitrary Python or sandbox claims."""
import ast
import base64
import http.client
import ipaddress
import operator
import re
import time
from pathlib import Path
from urllib.parse import urlsplit
from dataclasses import dataclass
from .recording import redact

class PolicyError(Exception):
    pass

def origin(url):
    p = urlsplit(url)
    if p.scheme != "http" or p.username or p.password or p.fragment or not p.hostname:
        raise PolicyError("only explicit HTTP loopback URLs without credentials/fragments are supported")
    try:
        address = ipaddress.ip_address(p.hostname)
    except ValueError:
        raise PolicyError("use a literal loopback IP, not a DNS name") from None
    if not address.is_loopback:
        raise PolicyError("V0.1 network tools are limited to literal loopback addresses")
    return str(address), p.port or 80

def read_file(args, context):
    root = Path(context.task.workspace).resolve()
    path = (root / args["path"]).resolve()
    if not path.is_relative_to(root) or path == root:
        raise PolicyError("file is outside the task workspace")
    # Reject linked components, including Windows junctions. Workspace is operator-owned.
    candidate = root / args["path"]
    for part in [candidate, *candidate.parents]:
        if part == root:
            break
        if part.is_symlink() or (hasattr(part, "is_junction") and part.is_junction()):
            raise PolicyError("linked paths are not permitted")
    if path.name.startswith(".") or path.suffix.lower() not in {".txt", ".log", ".csv", ".html"}:
        raise PolicyError("only non-hidden .txt/.log/.csv/.html challenge files are readable")
    with path.open("rb") as stream:
        data = stream.read(32769)
    if len(data) > 32768:
        raise ValueError("file exceeds 32KiB")
    return data.decode("utf-8", errors="replace")

def decode(args, context):
    data, encoding = args["text"], args["encoding"]
    if encoding == "base64":
        return base64.b64decode(data, validate=True).decode("utf-8")
    if encoding == "hex":
        return bytes.fromhex(data).decode("utf-8")
    if encoding == "rot13":
        import codecs
        return codecs.decode(data, "rot_13")
    raise ValueError("encoding must be base64, hex or rot13")

def extract(args, context):
    text = args["text"]
    if args["kind"] == "flag":
        return re.findall(r"flag\{[^\r\n{}]{1,256}\}", text)[:32]
    if args["kind"] == "payload":
        return re.findall(r"payload=([A-Za-z0-9+/=]+)", text)[:32]
    raise ValueError("kind must be flag or payload")

def calculate(args, context):
    tree = ast.parse(args["expression"], mode="eval")
    if len(list(ast.walk(tree))) > 40:
        raise ValueError("expression too complex")
    ops = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.FloorDiv: operator.floordiv, ast.Mod: operator.mod}
    def visit(node):
        if isinstance(node, ast.Constant) and type(node.value) is int:
            value = node.value
        elif isinstance(node, ast.BinOp) and type(node.op) in ops:
            value = ops[type(node.op)](visit(node.left), visit(node.right))
        elif isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
            value = -visit(node.operand)
        else:
            raise ValueError("only integer +, -, *, //, % are supported")
        if abs(value) > 10**12:
            raise ValueError("integer exceeds arithmetic limit")
        return value
    return visit(tree.body)

def http_get(args, context):
    url = args["url"]
    target = origin(url)
    if target not in {origin(v) for v in context.task.allowed_targets} or target in {origin(v) for v in context.task.denied_targets}:
        raise PolicyError("network target is not authorized")
    if context.requests >= context.task.max_requests:
        raise PolicyError("max_requests exhausted")
    context.requests += 1
    parts = urlsplit(url)
    timeout = min(5, context.deadline - time.monotonic())
    if timeout <= 0:
        raise TimeoutError("task deadline exceeded")
    connection = http.client.HTTPConnection(target[0], target[1], timeout=timeout)
    try:
        connection.request("GET", (parts.path or "/") + ("?" + parts.query if parts.query else ""), headers={"User-Agent": "Aegis-Cyber-Agent/0.1", "Connection": "close"})
        response = connection.getresponse()
        if 300 <= response.status < 400:
            raise PolicyError("redirects are disabled")
        data = response.read(32769)
        if len(data) > 32768:
            raise ValueError("HTTP response exceeds 32KiB")
        return {"status": response.status, "headers": redact(dict(response.getheaders())), "body": data.decode("utf-8", errors="replace")}
    finally:
        connection.close()

@dataclass
class Tool:
    name: str
    parameters: tuple[str, ...]
    handler: object
    description: str

@dataclass
class ToolContext:
    task: object
    deadline: float
    requests: int = 0

class ToolRegistry:
    def __init__(self):
        self.tools = {}

    def register(self, tool):
        if not isinstance(tool, Tool) or tool.name in self.tools:
            raise ValueError("invalid or duplicate tool")
        self.tools[tool.name] = tool

    def catalog(self, allowed):
        return [{"name": t.name, "parameters": {p: "string" for p in t.parameters}, "description": t.description}
                for t in self.tools.values() if t.name in allowed]

    def call(self, name, args, context):
        if name not in context.task.allowed_tools:
            raise PolicyError("tool not authorized")
        if name not in self.tools:
            raise ValueError("tool unavailable")
        tool = self.tools[name]
        if not isinstance(args, dict) or set(args) != set(tool.parameters) or any(not isinstance(v, str) or len(v) > 32768 for v in args.values()):
            raise ValueError("invalid tool arguments")
        return tool.handler(args, context)

def builtin_tools():
    registry = ToolRegistry()
    for tool in [Tool("file_read", ("path",), read_file, "Read challenge text inside workspace"),
                 Tool("decode", ("text", "encoding"), decode, "Decode base64, hex or rot13"),
                 Tool("extract", ("text", "kind"), extract, "Extract flag or payload= records"),
                 Tool("calculate", ("expression",), calculate, "Bounded integer arithmetic, no code execution"),
                 Tool("http_get", ("url",), http_get, "GET literal loopback HTTP; no redirects")]:
        registry.register(tool)
    return registry
