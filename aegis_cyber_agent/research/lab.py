"""Inert HTML markup probe against our own nonce-bound loopback fixture only."""
from contextlib import contextmanager
import html
import secrets
import time
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit, urlencode

from ..benchmarks import local_server
from ..tools import ToolContext, http_get
from .store import target_url

@contextmanager
def research_lab():
    nonce = secrets.token_hex(16)
    def responder(path):
        parsed = urlsplit(path)
        if parsed.path not in {"/vulnerable/search", "/fixed/search"}:
            return 404, "not found", {"Content-Type": "text/plain"}
        value = parse_qs(parsed.query).get("q", [""])[0][:512]
        rendered = value if parsed.path.startswith("/vulnerable/") else html.escape(value, quote=True)
        return 200, f"<html><body><div data-lab='{nonce}'>{rendered}</div></body></html>", {"Content-Type": "text/html; charset=utf-8", "Content-Security-Policy": "default-src 'none'; sandbox"}
    with local_server("", responder=responder) as base:
        yield SimpleNamespace(base=base, nonce=nonce, active=True)

def validate_local(store, finding_id, lab):
    finding = store.get(finding_id)
    expected = finding["target"]
    if expected not in {target_url(lab.base + p) for p in ("/vulnerable/search", "/fixed/search")} or finding["vulnerability_type"] != "html_injection":
        raise ValueError("only the exact built-in lab finding can be validated; use reproduce for external observations")
    context = ToolContext(SimpleNamespace(allowed_targets=[lab.base], denied_targets=[], max_requests=8), time.monotonic() + 10)
    exchanges, observations, errors = [], [], []
    outcome = "inconclusive"
    for repeat in range(2):
        marker = "<aegis-probe>" + secrets.token_hex(12) + "</aegis-probe>"
        checks = {}
        for version in ("vulnerable", "fixed"):
            path = urlsplit(expected).path if version == "vulnerable" else "/fixed/search"
            url = lab.base + path + "?" + urlencode({"q": marker})
            request = {"method": "GET", "url": url, "body": ""}
            try:
                response = http_get({"url": url}, context)
                exchanges.append({"repeat": repeat, "role": "candidate" if version == "vulnerable" else "fixed_control", "endpoint_version": path.split("/")[1], "request": request, "response": response})
                body = response["body"]
                checks[version] = {"http_ok": response["status"] == 200, "lab_identity": lab.nonce in body,
                                   "unescaped_marker": marker in body, "escaped_marker": html.escape(marker, quote=True) in body}
            except Exception as exc:
                errors.append(f"{version}: {type(exc).__name__}: {exc}")
                exchanges.append({"repeat": repeat, "version": version, "request": request, "error": errors[-1]})
        observations.append(checks)
    if errors:
        reason = "A local request failed; no validation conclusion"
    elif any(not all(c[v]["http_ok"] and c[v]["lab_identity"] for v in ("vulnerable", "fixed")) for c in observations):
        outcome, reason = "blocked", "The endpoint did not match the nonce-bound built-in lab"
    elif all(c["vulnerable"]["unescaped_marker"] and not c["fixed"]["unescaped_marker"] and c["fixed"]["escaped_marker"] for c in observations):
        outcome, reason = "validated", "Two fresh inert markers were reflected unescaped in vulnerable HTML and escaped in the fixed version"
    elif all(not c["vulnerable"]["unescaped_marker"] and c["vulnerable"]["escaped_marker"] for c in observations):
        outcome, reason = "false_positive", "The claimed vulnerable fixture escaped both markers; this specific hypothesis was not reproduced"
    else:
        reason = "Differential evidence is inconsistent; inspect request/response pairs"
    validation = {"engine": "builtin-html-lab-v1", "target": expected, "status": outcome, "reason": reason,
                  "scope": "builtin_local_lab_only", "observations": observations, "exchanges": exchanges, "errors": errors,
                  "limitations": ["Only HTML markup reflection was tested; no JavaScript execution or real-user impact was proven", "This result cannot validate a different original target"]}
    with store.db:
        evidence_id = store.record_validation(finding_id, validation)
    return {"finding_id": finding_id, "evidence_id": evidence_id, **validation}

def reproduce(store, original_id):
    original = store.get(original_id)
    if original["vulnerability_type"] not in {"html_injection", "cwe-79"}:
        raise ValueError("no local validator for this vulnerability type; only HTML injection/CWE-79 hypotheses have a fixture")
    with research_lab() as lab:
        with store.db:
            child = store.import_observation(title="Local HTML injection reproduction (not original target validation)",
                target=lab.base + "/vulnerable/search", vulnerability_type="html_injection", detector="aegis-local-html-injection",
                severity="unknown", payload={"reproduction_of": original_id, "original_target": original["target"]}, source={"format": "local_reproduction"})
            finding = store.get(child)
            finding["related_to"] = original_id
            store._save(finding, "Local fixture reproduction linked to original; original status unchanged")
        return validate_local(store, child, lab)
