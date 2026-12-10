"""Offline imports only; never fetch URLs or execute Nuclei templates."""
import base64
import hashlib
import json
from pathlib import Path
import re

from .store import target_url

MAX_FILE = 8 * 1024 * 1024

def _records(text):
    try:
        value = json.loads(text)
    except json.JSONDecodeError:
        value = [json.loads(line) for line in text.splitlines() if line.strip()]
    return value if isinstance(value, list) else [value]

def _raw_pair(request, response, url=None):
    if not isinstance(request, str) or not isinstance(response, str):
        raise ValueError("HTTP request and response must be strings")
    request = request.replace("\r\n", "\n")
    response = response.replace("\r\n", "\n")
    first = re.match(r"([A-Z]+) (\S+) HTTP/1\.[01]\n", request)
    if not first or not re.match(r"HTTP/1\.[01] \d{3}(?: |\n)", response):
        raise ValueError("invalid raw HTTP/1 request or response")
    if not url:
        if first[2].startswith(("http://", "https://")):
            url = first[2]
        else:
            host = re.search(r"(?im)^Host:\s*([^\n]+)", request)
            if not host:
                raise ValueError("relative HTTP request needs Host or explicit url")
            url = "http://" + host[1].strip() + first[2]
    return {"url": target_url(url), "request": request, "response": response}

def _har(entries):
    if not isinstance(entries, list) or len(entries) > 10000:
        raise ValueError("HAR entries must be an array of at most 10000 exchanges")
    records = []
    for entry in entries:
        if not isinstance(entry, dict) or not all(isinstance(entry.get(k), dict) for k in ("request", "response")):
            raise ValueError("HAR entries require request and response objects")
        request, response = entry["request"], entry["response"]
        content = response.get("content", {})
        if not isinstance(content, dict) or not isinstance(content.get("text", ""), str) or not isinstance(request.get("postData", {}), dict):
            raise ValueError("HAR content/postData must be objects with text strings")
        body = content.get("text", "")
        if content.get("encoding") == "base64":
            body = base64.b64decode(body, validate=True).decode("utf-8", errors="replace")
        def headers(items):
            if not isinstance(items, list) or not all(isinstance(h, dict) and isinstance(h.get("name"), str) and isinstance(h.get("value"), str) for h in items):
                raise ValueError("HAR headers must be name/value string objects")
            # Convert name/value arrays before redaction so sensitive header names are recognized.
            return "\n".join(f"{h['name']}: {h['value']}" for h in items)
        raw_request = f"{request['method']} {request['url']} HTTP/1.1\n" + headers(request.get("headers", [])) + "\n\n" + request.get("postData", {}).get("text", "")
        raw_response = f"HTTP/1.1 {int(response['status'])} {response.get('statusText', '')}\n" + headers(response.get("headers", [])) + "\n\n" + body
        records.append(_raw_pair(raw_request, raw_response, request["url"]))
    return records

def import_file(store, path, kind):
    path = Path(path)
    with path.open("rb") as stream:
        raw = stream.read(MAX_FILE + 1)
    if len(raw) > MAX_FILE:
        raise ValueError("import file exceeds 8MiB")
    text = raw.decode("utf-8-sig")
    source = {"filename": path.name, "sha256_original": hashlib.sha256(raw).hexdigest(), "format": kind}
    if kind == "http-raw":
        parts = re.split(r"\r?\n(?=HTTP/1\.[01] \d{3}(?: |\r?\n))", text, maxsplit=1)
        if len(parts) != 2:
            raise ValueError("raw exchange requires a request followed by an HTTP response status line")
        records = [_raw_pair(parts[0] + "\n", parts[1])]
    elif kind == "har":
        document = json.loads(text)
        if not isinstance(document, dict) or not isinstance(document.get("log"), dict):
            raise ValueError("HAR requires a log object")
        records = _har(document["log"].get("entries"))
    elif kind in {"nuclei", "http-json"}:
        records = _records(text)
    else:
        raise ValueError("format must be nuclei, http-json, http-raw or har")
    if not records or len(records) > 10000:
        raise ValueError("import must contain 1..10000 records")
    normalized = []
    for number, record in enumerate(records, 1):
        if not isinstance(record, dict):
            raise ValueError(f"record {number} must be an object")
        if kind == "nuclei":
            info = record.get("info", {})
            if not isinstance(info, dict) or not isinstance(record.get("template-id"), str):
                raise ValueError(f"record {number}: missing template-id or invalid info")
            target = target_url(record.get("matched-at") or record.get("host"))
            classification = info.get("classification") or {}
            if not isinstance(classification, dict):
                raise ValueError(f"record {number}: classification must be an object")
            cwe = classification.get("cwe-id", [])
            cwe = [cwe] if isinstance(cwe, str) else cwe
            if not isinstance(cwe, list) or not all(isinstance(v, str) for v in cwe):
                raise ValueError(f"record {number}: cwe-id must be a string or string array")
            vuln_type = "html_injection" if record["template-id"] == "aegis-local-html-injection" else str(cwe[0]).lower() if cwe else "unknown"
            normalized.append(dict(title=info.get("name", record["template-id"]), target=target,
                vulnerability_type=vuln_type, detector=record["template-id"], severity=info.get("severity", "unknown"),
                payload=record, source={**source, "record": number}))
        else:
            pair = _raw_pair(record.get("request"), record.get("response"), record.get("url"))
            normalized.append(dict(title="Imported HTTP observation (needs triage)", target=pair["url"], vulnerability_type="unknown",
                                   detector="http-observation", severity="unknown", payload=pair, source={**source, "record": number}))
    # Atomic file import: malformed records cannot leave partial findings behind.
    with store.db:
        ids = [store.import_observation(**record) for record in normalized]
    return {"imported_records": len(ids), "unique_findings": len(set(ids)), "finding_ids": list(dict.fromkeys(ids)), "source": source}
