"""Structured, offline policy prechecks; never a promise of acceptance or payout."""
from datetime import date, datetime, timezone, timedelta
import hashlib
import json
from pathlib import Path
from urllib.parse import urlsplit

from .store import canonical, target_url

def read_rules(path):
    path = Path(path)
    if path.stat().st_size > 1024 * 1024:
        raise ValueError("rules file exceeds 1MiB")
    value = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(value, dict) or value.get("schema_version") != 1:
        raise ValueError("rules require schema_version=1")
    for key in ("allowed_targets", "denied_targets", "excluded_types", "accepted_types", "reward_restrictions"):
        if key in value and (not isinstance(value[key], list) or not all(isinstance(v, str) for v in value[key])):
            raise ValueError(f"{key} must be a string array")
    return value

def _matches(target, pattern):
    # Explicit URL origin and optional path prefix only. No fuzzy substring/suffix match.
    raw = urlsplit(pattern)
    if raw.query or raw.fragment or "*" in pattern or "%" in raw.path or "/../" in raw.path or "/./" in raw.path:
        raise ValueError("unsupported scope expression")
    p = urlsplit(target_url(pattern))
    t = urlsplit(target)
    if "%" in t.path or any(part in {".", ".."} for part in t.path.split("/")) or any(part in {".", ".."} for part in p.path.split("/")):
        raise ValueError("ambiguous path normalization requires manual review")
    if p.query or p.fragment:
        raise ValueError("scope patterns must be origins or path prefixes, without queries/fragments")
    return (t.scheme, t.netloc) == (p.scheme, p.netloc) and (p.path == "/" or t.path == p.path or t.path.startswith(p.path.rstrip("/") + "/"))

def precheck(store, finding_id, rules=None, *, as_of=None):
    finding = store.get(finding_id)
    as_of = date.fromisoformat(as_of) if isinstance(as_of, str) else as_of or datetime.now(timezone(timedelta(hours=8))).date()
    checks = {}
    manual = []
    if rules is None:
        rules = {}
        manual.append("No project rules supplied")
    source = rules.get("source")
    fresh = False
    try:
        if not isinstance(source, dict) or not source.get("url") or not source.get("reviewed_at") or not source.get("expires_at"):
            raise ValueError("missing source")
        if urlsplit(source["url"]).scheme not in {"http", "https"} or not urlsplit(source["url"]).hostname:
            raise ValueError("invalid source URL")
        reviewed, expires = date.fromisoformat(source["reviewed_at"]), date.fromisoformat(source["expires_at"])
        fresh = reviewed <= as_of <= expires
    except (ValueError, TypeError):
        pass
    if not fresh:
        manual.append("Rule source missing, invalid, future-dated or expired; manual review required")
    try:
        denied = any(_matches(finding["target"], p) for p in rules.get("denied_targets", []))
        allowed = any(_matches(finding["target"], p) for p in rules.get("allowed_targets", []))
        checks["target_scope"] = {"status": "denied" if denied else "allowed" if allowed else "out_of_scope" if "allowed_targets" in rules else "unknown", "basis": "Exact origin and path-segment matching; deny takes precedence"}
    except (ValueError, TypeError):
        checks["target_scope"] = {"status": "unknown", "basis": "Invalid or unsupported scope pattern; review manually"}
        manual.append("Scope parsing incomplete")
    category = finding["vulnerability_type"]
    checks["excluded_type"] = {"status": "excluded" if category in rules.get("excluded_types", []) else "not_excluded" if "excluded_types" in rules and category != "unknown" else "unknown", "basis": category}
    checks["accepted_type"] = {"status": "accepted" if category != "unknown" and category in rules.get("accepted_types", []) else "not_accepted" if "accepted_types" in rules and category != "unknown" else "unknown", "basis": "Explicit accepted_types list, not inferred from absence of exclusions"}
    evidence = store.evidence(finding_id)
    local_validated = finding["status"] == "validated" and any(e["kind"] == "local_validation" and e["payload"].get("status") == "validated" for e in evidence)
    checks["severity_support"] = {"status": "insufficient", "basis": "Local HTML behavior verified; business impact and CVSS not established" if local_validated else "No independent evidence sufficient for severity assessment", "scanner_claim": finding["scanner_severity"], "assessed": finding["assessed_severity"]}
    restrictions = rules.get("reward_restrictions")
    checks["reward_eligibility"] = {"status": "manual_review", "restrictions": restrictions,
                                    "basis": "Restrictions explicitly listed; user eligibility has not been checked" if restrictions is not None else "Reward eligibility restrictions were not supplied"}
    manual.append("Severity, actual program acceptance and researcher reward eligibility require human review")
    blocked = fresh and (checks["target_scope"]["status"] in {"denied", "out_of_scope"} or checks["excluded_type"]["status"] == "excluded" or checks["accepted_type"]["status"] == "not_accepted")
    result = {"finding_id": finding_id, "project": rules.get("project", "unknown"), "as_of": as_of.isoformat(),
              "rule_source": source, "rules_sha256": hashlib.sha256(canonical(rules).encode()).hexdigest(),
              "rules_fresh": fresh, "checks": checks, "decision": "blocked" if blocked else "manual_review", "manual_review_reasons": manual,
              "guarantees_acceptance": False, "guarantees_reward": False}
    with store.db:
        result["evidence_id"] = store.add_evidence(finding_id, "policy_precheck", result)
    return result
