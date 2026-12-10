"""SQLite finding state and content-addressed, redacted evidence."""
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode

from ..recording import redact

STATES = ("suspected", "validated", "inconclusive", "false_positive", "blocked")

def now():
    return datetime.now(timezone.utc).isoformat()

def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))

def target_url(value):
    if not isinstance(value, str) or len(value) > 8192:
        raise ValueError("target must be an HTTP(S) URL under 8KiB")
    p = urlsplit(value)
    if p.scheme not in {"http", "https"} or not p.hostname or p.username or p.password:
        raise ValueError("target requires HTTP(S), hostname and no embedded credentials")
    host = p.hostname.lower()
    host = f"[{host}]" if ":" in host else host
    port = p.port
    netloc = host + (f":{port}" if port and port != {"http": 80, "https": 443}[p.scheme] else "")
    # Keep query values for accurate deduplication; redact obvious credential parameters.
    query = urlencode(sorted((k, "[REDACTED]" if any(s in k.lower() for s in ("token", "key", "password", "secret", "cookie")) else v)
                             for k, v in parse_qsl(p.query, keep_blank_values=True)))
    return urlunsplit((p.scheme.lower(), netloc, p.path or "/", query, ""))

@dataclass
class Finding:
    finding_id: str
    fingerprint: str
    title: str
    target: str
    vulnerability_type: str
    detector: str
    status: str = "suspected"
    scanner_severity: str = "unknown"
    assessed_severity: str = "unknown"
    description: str = "Imported observation; not independently verified."
    validation_scope: str = "not_validated"
    related_to: str | None = None

class ResearchStore:
    def __init__(self, path):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.executescript('''
        CREATE TABLE IF NOT EXISTS findings (id TEXT PRIMARY KEY, fingerprint TEXT UNIQUE NOT NULL, data TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS evidence (id TEXT PRIMARY KEY, kind TEXT NOT NULL, payload TEXT NOT NULL, recorded_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS links (finding_id TEXT REFERENCES findings(id), evidence_id TEXT REFERENCES evidence(id), PRIMARY KEY(finding_id,evidence_id));
        CREATE TABLE IF NOT EXISTS history (seq INTEGER PRIMARY KEY, finding_id TEXT REFERENCES findings(id), recorded_at TEXT NOT NULL, status TEXT NOT NULL, reason TEXT NOT NULL);
        ''')

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.db.close()

    def add_evidence(self, finding_id, kind, payload):
        self.get(finding_id)
        payload = redact(payload)
        packed = canonical({"kind": kind, "payload": payload})
        evidence_id = hashlib.sha256(packed.encode()).hexdigest()
        self.db.execute("INSERT OR IGNORE INTO evidence VALUES (?,?,?,?)", (evidence_id, kind, canonical(payload), now()))
        self.db.execute("INSERT OR IGNORE INTO links VALUES (?,?)", (finding_id, evidence_id))
        return evidence_id

    def import_observation(self, *, title, target, vulnerability_type, detector, severity, payload, source):
        target = target_url(target)
        identity = canonical([target, vulnerability_type, detector])
        fingerprint = hashlib.sha256(identity.encode()).hexdigest()
        finding_id = "finding-" + fingerprint[:24]
        if not self.db.execute("SELECT 1 FROM findings WHERE fingerprint=?", (fingerprint,)).fetchone():
            finding = Finding(finding_id, fingerprint, str(title)[:500], target, str(vulnerability_type)[:100], str(detector)[:200], scanner_severity=str(severity)[:40])
            self.db.execute("INSERT INTO findings VALUES (?,?,?)", (finding_id, fingerprint, canonical(redact(asdict(finding)))))
            self.db.execute("INSERT INTO history(finding_id,recorded_at,status,reason) VALUES (?,?,?,?)", (finding_id, now(), "suspected", "Imported observation; scanner status is not trusted"))
        self.add_evidence(finding_id, "import", {"source": source, "observation": payload})
        return finding_id

    def get(self, finding_id):
        row = self.db.execute("SELECT data FROM findings WHERE id=?", (finding_id,)).fetchone()
        if not row:
            raise ValueError("unknown finding_id")
        return json.loads(row["data"])

    def list(self):
        return [json.loads(row[0]) for row in self.db.execute("SELECT data FROM findings ORDER BY id")]

    def evidence(self, finding_id):
        self.get(finding_id)
        result = []
        for row in self.db.execute("SELECT e.* FROM evidence e JOIN links l ON l.evidence_id=e.id WHERE l.finding_id=? ORDER BY e.recorded_at,e.id", (finding_id,)):
            payload = json.loads(row["payload"])
            expected = hashlib.sha256(canonical({"kind": row["kind"], "payload": payload}).encode()).hexdigest()
            if expected != row["id"]:
                raise ValueError("evidence integrity check failed")
            result.append({"evidence_id": row["id"], "kind": row["kind"], "payload": payload, "recorded_at": row["recorded_at"]})
        return result

    def history(self, finding_id):
        return [dict(row) for row in self.db.execute("SELECT * FROM history WHERE finding_id=? ORDER BY seq", (finding_id,))]

    def set_status(self, finding_id, status, reason):
        if status not in STATES or status == "validated":
            raise ValueError("validated requires the built-in local validator; select another valid state")
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("a review reason is required")
        finding = self.get(finding_id)
        finding["status"] = status
        finding["validation_scope"] = "not_validated"
        finding["assessed_severity"] = "unknown"
        self._save(finding, reason)

    def _save(self, finding, reason):
        self.db.execute("UPDATE findings SET data=? WHERE id=?", (canonical(redact(finding)), finding["finding_id"]))
        self.db.execute("INSERT INTO history(finding_id,recorded_at,status,reason) VALUES (?,?,?,?)", (finding["finding_id"], now(), finding["status"], redact(reason)))

    def record_validation(self, finding_id, validation):
        finding = self.get(finding_id)
        if validation.get("target") != finding["target"] or validation.get("engine") != "builtin-html-lab-v1":
            raise ValueError("validation must match the exact local finding target")
        evidence_id = self.add_evidence(finding_id, "local_validation", validation)
        finding["status"] = validation["status"]
        finding["validation_scope"] = "builtin_local_lab_only"
        finding["assessed_severity"] = "unknown"
        self._save(finding, validation["reason"])
        return evidence_id
