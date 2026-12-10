import base64
from datetime import date
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from aegis_cyber_agent.research import ResearchStore, import_file
from aegis_cyber_agent.research.cli import demo
from aegis_cyber_agent.research.lab import research_lab, validate_local, reproduce
from aegis_cyber_agent.research.reports import generate_report
from aegis_cyber_agent.research.rules import precheck, read_rules
from aegis_cyber_agent.research.store import target_url

class ResearchTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = ResearchStore(self.root / "research.sqlite3")

    def tearDown(self):
        self.store.db.close()
        self.temp.cleanup()

    def file(self, name, value):
        path = self.root / name
        path.write_text(value if isinstance(value, str) else json.dumps(value), encoding="utf-8", newline="")
        return path

    def observation(self, target="https://example.test/search", detector="test-template"):
        return {"template-id": detector, "matched-at": target, "info": {"name": "Suspicious reflection", "severity": "high"}, "status": "validated"}

    def finding(self, target="https://example.test/search", detector="test-template"):
        return import_file(self.store, self.file("nuclei.json", self.observation(target, detector)), "nuclei")["finding_ids"][0]

    def rules(self, **extra):
        return {"schema_version": 1, "project": "Synthetic test policy", "source": {"url": "https://example.test/policy", "reviewed_at": "2026-12-01", "expires_at": "2026-12-31"},
                "allowed_targets": ["https://example.test"], "denied_targets": [], "excluded_types": [], "accepted_types": ["unknown"], "reward_restrictions": ["Employees excluded"], **extra}

    def test_nuclei_json_jsonl_dedup_no_scanner_validation(self):
        item = self.observation()
        first = import_file(self.store, self.file("scan.json", [item, item]), "nuclei")
        second = import_file(self.store, self.file("scan.jsonl", json.dumps(item) + "\n" + json.dumps(item)), "nuclei")
        self.assertEqual(first["finding_ids"], second["finding_ids"])
        self.assertEqual(len(self.store.list()), 1)
        found = self.store.get(first["finding_ids"][0])
        self.assertEqual(found["status"], "suspected")
        self.assertEqual(found["assessed_severity"], "unknown")
        self.assertEqual(len(self.store.evidence(found["finding_id"])), 4)

    def test_atomic_import(self):
        with self.assertRaises(ValueError):
            import_file(self.store, self.file("bad.json", [self.observation(), {"bad": True}]), "nuclei")
        self.assertEqual(self.store.list(), [])

    def test_malformed_har_and_unsupported_validator(self):
        for value in [[], {"log": []}, {"log": {"entries": [None]}}, {"log": {"entries": [{"request": {}, "response": {"content": []}}]}}]:
            with self.assertRaises(ValueError):
                import_file(self.store, self.file("bad.har", value), "har")
        with self.assertRaises(ValueError):
            reproduce(self.store, self.finding())

    def test_ambiguous_scope_and_unknown_type(self):
        fid = self.finding("https://example.test/a/%2e%2e/search")
        result = precheck(self.store, fid, self.rules(), as_of="2026-12-04")
        self.assertEqual(result["checks"]["target_scope"]["status"], "unknown")
        self.assertEqual(result["checks"]["accepted_type"]["status"], "unknown")

    def test_no_network_on_import_or_rules(self):
        with patch("socket.socket.connect", side_effect=AssertionError("must not connect")):
            fid = self.finding()
            result = precheck(self.store, fid, self.rules(), as_of="2026-12-04")
        self.assertFalse(result["guarantees_reward"])

    def test_raw_http_and_json_capture(self):
        request = "GET /page HTTP/1.1\r\nHost: example.test\r\nCookie: session=private-cookie\r\n\r\n"
        response = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<p>evidence</p>"
        first = import_file(self.store, self.file("pair.http", request + response), "http-raw")
        second = import_file(self.store, self.file("pair.json", {"url": "http://example.test/page", "request": request, "response": response}), "http-json")
        self.assertEqual(first["finding_ids"], second["finding_ids"])
        self.assertNotIn("private-cookie", json.dumps(self.store.evidence(first["finding_ids"][0])))

    def test_har_base64_and_header_redaction(self):
        har = {"log": {"entries": [{"request": {"method": "GET", "url": "https://example.test", "headers": [{"name": "Authorization", "value": "Bearer private-auth"}]},
                                   "response": {"status": 200, "content": {"text": base64.b64encode(b"evidence").decode(), "encoding": "base64"}, "headers": []}}]}}
        result = import_file(self.store, self.file("capture.har", har), "har")
        evidence = json.dumps(self.store.evidence(result["finding_ids"][0]))
        self.assertIn("evidence", evidence)
        self.assertNotIn("private-auth", evidence)

    def test_dedup_preserves_query_values_and_normalizes_host(self):
        self.assertEqual(target_url("https://EXAMPLE.test:443/a?b=2&a=1#x"), "https://example.test/a?a=1&b=2")
        self.assertNotEqual(self.finding("https://example.test/a?id=1"), self.finding("https://example.test/a?id=2"))

    def test_manual_states_and_reimport_history(self):
        fid = self.finding()
        for state in ["inconclusive", "false_positive", "blocked", "suspected"]:
            with self.store.db:
                self.store.set_status(fid, state, "manual review")
            self.assertEqual(self.store.get(fid)["status"], state)
        with self.assertRaises(ValueError):
            self.store.set_status(fid, "validated", "scanner says yes")
        self.store.set_status(fid, "blocked", "not authorized")
        self.finding()
        self.assertEqual(self.store.get(fid)["status"], "blocked")
        self.assertGreaterEqual(len(self.store.history(fid)), 6)

    def test_evidence_integrity(self):
        fid = self.finding()
        eid = self.store.evidence(fid)[0]["evidence_id"]
        self.store.db.execute("UPDATE evidence SET payload='{}' WHERE id=?", (eid,))
        with self.assertRaises(ValueError):
            generate_report(self.store, fid, self.root / "reports")

    def test_local_vulnerable_and_fixed_differential(self):
        with research_lab() as lab:
            fid = self.finding(lab.base + "/vulnerable/search", "aegis-local-html-injection")
            result = validate_local(self.store, fid, lab)
            self.assertEqual(result["status"], "validated")
            self.assertEqual(len(result["exchanges"]), 4)
            for observations in result["observations"]:
                self.assertTrue(observations["vulnerable"]["unescaped_marker"])
                self.assertFalse(observations["fixed"]["unescaped_marker"])
                self.assertTrue(observations["fixed"]["escaped_marker"])
            fixed = self.finding(lab.base + "/fixed/search", "aegis-local-html-injection")
            self.assertEqual(validate_local(self.store, fixed, lab)["status"], "false_positive")

    def test_foreign_target_cannot_be_validated_by_lab(self):
        fid = self.finding("https://example.test/search", "aegis-local-html-injection")
        with research_lab() as lab, self.assertRaises(ValueError):
            validate_local(self.store, fid, lab)
        child = reproduce(self.store, fid)
        self.assertEqual(child["status"], "validated")
        self.assertEqual(self.store.get(fid)["status"], "suspected")
        self.assertEqual(self.store.get(child["finding_id"])["related_to"], fid)

    def test_validation_transport_error_is_inconclusive(self):
        with research_lab() as lab:
            fid = self.finding(lab.base + "/vulnerable/search", "aegis-local-html-injection")
            with patch("aegis_cyber_agent.research.lab.http_get", side_effect=TimeoutError("test timeout")):
                result = validate_local(self.store, fid, lab)
        self.assertEqual(result["status"], "inconclusive")
        self.assertEqual(len(result["errors"]), 4)
        self.assertEqual(len(result["exchanges"]), 4)

    def test_wrong_lab_identity_is_blocked(self):
        with research_lab() as lab:
            fid = self.finding(lab.base + "/vulnerable/search", "aegis-local-html-injection")
            with patch("aegis_cyber_agent.research.lab.http_get", return_value={"status": 200, "body": "different service"}):
                self.assertEqual(validate_local(self.store, fid, lab)["status"], "blocked")

    def test_rules_missing_expired_and_future(self):
        fid = self.finding()
        for rules in [None, {}, self.rules(source={"url": "https://example.test/policy", "reviewed_at": "2025-01-01", "expires_at": "2025-12-31"}),
                      self.rules(source={"url": "https://example.test/policy", "reviewed_at": "2027-01-01", "expires_at": "2027-12-31"})]:
            result = precheck(self.store, fid, rules, as_of=date(2026,12,4))
            self.assertFalse(result["rules_fresh"])
            self.assertEqual(result["decision"], "manual_review")

    def test_scope_exactness_deny_type_and_rewards(self):
        fid = self.finding()
        result = precheck(self.store, fid, self.rules(denied_targets=["https://example.test/search"]), as_of="2026-12-04")
        self.assertEqual(result["checks"]["target_scope"]["status"], "denied")
        self.assertEqual(result["decision"], "blocked")
        evil = self.finding("https://example.test.evil.invalid/search")
        self.assertEqual(precheck(self.store, evil, self.rules(), as_of="2026-12-04")["checks"]["target_scope"]["status"], "out_of_scope")
        result = precheck(self.store, fid, self.rules(excluded_types=["unknown"]), as_of="2026-12-04")
        self.assertEqual(result["checks"]["excluded_type"]["status"], "excluded")
        self.assertEqual(result["checks"]["reward_eligibility"]["restrictions"], ["Employees excluded"])
        self.assertEqual(result["checks"]["severity_support"]["status"], "insufficient")

    def test_unsupported_scope_requires_manual_review(self):
        fid = self.finding()
        result = precheck(self.store, fid, self.rules(allowed_targets=["https://*.example.test"]), as_of="2026-12-04")
        self.assertEqual(result["checks"]["target_scope"]["status"], "unknown")

    def test_report_does_not_invent_impact_or_reward(self):
        fid = self.finding()
        result = generate_report(self.store, fid, self.root / "reports", self.rules(), as_of="2026-12-04")
        report = json.loads(Path(result["report_json"]).read_text())
        self.assertTrue(report["draft"])
        self.assertFalse(report["submitted"])
        self.assertEqual(report["severity_basis"]["assessed"], "unknown")
        self.assertFalse(report["policy_precheck"]["guarantees_acceptance"])
        self.assertEqual(report["real_llm"], "not_run")

    def test_demo_end_to_end(self):
        result = demo(self.root / "demo")
        self.assertEqual(result["import"]["imported_records"], 2)
        self.assertEqual(result["import"]["unique_findings"], 1)
        self.assertEqual(result["validation"]["status"], "validated")
        self.assertTrue(Path(result["report"]["report_markdown"]).exists())
        self.assertEqual(result["report"]["policy_decision"], "manual_review")

if __name__ == "__main__":
    unittest.main()
