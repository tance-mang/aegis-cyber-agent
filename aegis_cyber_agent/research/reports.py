"""Evidence-backed Markdown/JSON drafts; never submits reports."""
import html
import json
import re
from pathlib import Path
import uuid

from .rules import precheck
from .store import now

def analyze(store, finding_id):
    finding = store.get(finding_id)
    evidence = store.evidence(finding_id)
    validated = finding["status"] == "validated"
    return {"finding_id": finding_id, "method": "offline_deterministic_triage", "real_llm": "not_run",
            "observation_count": sum(e["kind"] == "import" for e in evidence),
            "assessment": "Local HTML reflection independently validated" if validated else "Observation requires independent verification; scanner severity is a claim",
            "next_steps": ["Review imported evidence and classify the suspected weakness", "Use reproduce only for the built-in local fixture; do not infer original target validation", "Review project rules and unknown business impact"],
            "unknowns": ["Original-target exploitability outside the built-in fixture", "Business/user impact", "CVSS vector and defensible severity", "Program acceptance and reward eligibility"]}

def generate_report(store, finding_id, output, rules=None, *, as_of=None):
    # Re-evaluate at report time; never reuse a previously fresh cached policy conclusion.
    policy = precheck(store, finding_id, rules, as_of=as_of)
    finding = store.get(finding_id)
    analysis = analyze(store, finding_id)
    evidence = store.evidence(finding_id)
    validations = [e for e in evidence if e["kind"] == "local_validation"]
    steps = ["Import supplied Nuclei or HTTP observations without contacting their target"]
    if validations:
        steps.extend(["Start the built-in HTTP fixture on 127.0.0.1 with a random port and instance nonce", "Send two fresh inert markup probes to the candidate and fixed endpoints", "Compare original versus HTML-escaped markers and preserve requests, responses, errors and nonce checks"])
    else:
        steps.append("No independent local verification has been performed")
    report = {"format_version": "0.2-alpha", "draft": True, "generated_at": now(), "finding": finding,
              "description": finding["title"] + "; " + analysis["assessment"], "analysis": analysis,
              "verification_steps": steps, "evidence": evidence, "state_history": store.history(finding_id),
              "business_impact": {"observed": "Unescaped inert HTML markup in the built-in fixture only" if finding["status"] == "validated" else "No confirmed impact", "unproven": "Script execution, account access, data loss and real-user/business impact"},
              "severity_basis": {"scanner_claim": finding["scanner_severity"], "assessed": "unknown", "cvss": None, "reason": policy["checks"]["severity_support"]["basis"]},
              "remediation": ["For HTML text contexts, encode untrusted values before rendering; use context-appropriate encoding elsewhere", "Keep regression tests for both vulnerable and fixed behavior; CSP is defense in depth, not a replacement for output encoding"] if finding["vulnerability_type"] == "html_injection" else ["Confirm the weakness and affected component before choosing a specific fix"],
              "policy_precheck": policy, "unknowns": analysis["unknowns"], "real_llm": "not_run", "submitted": False}
    folder = Path(output) / (finding_id + "-" + uuid.uuid4().hex[:8])
    folder.mkdir(parents=True, exist_ok=False)
    (folder / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    def safe(value):
        return html.escape(str(value), quote=False).replace("`", "&#96;")
    lines = ["# 漏洞研究报告草稿", "", "此报告未提交任何平台；本地复现不代表原始目标已验证。", "",
             "## 漏洞描述", safe(report["description"]), "", f"状态：{finding['status']}；验证范围：{finding['validation_scope']}",
             f"目标：{safe(finding['target'])}", "", "## 验证步骤"]
    lines += [f"{i}. {safe(step)}" for i, step in enumerate(steps, 1)]
    lines += ["", "## 证据"]
    for e in evidence:
        packed = json.dumps(e, ensure_ascii=False, indent=2)
        fence = "~" * (max([len(part) for part in re.findall(r"~+", packed)] + [2]) + 1)
        lines.extend([f"证据 {e['evidence_id']}（{e['kind']}，脱敏副本哈希已校验）", fence + "json", packed, fence, ""])
    for title, section in [("业务影响", report["business_impact"]), ("严重等级依据", report["severity_basis"]), ("平台规则预检查", policy)]:
        lines += ["## " + title, "", safe(json.dumps(section, ensure_ascii=False, indent=2)), ""]
    lines += ["## 修复建议", ""] + ["- " + safe(v) for v in report["remediation"]]
    lines += ["", "## 未知事项", ""] + ["- " + safe(v) for v in report["unknowns"]]
    (folder / "report.md").write_text("\n".join(lines), encoding="utf-8")
    return {"finding_id": finding_id, "status": finding["status"], "report_json": str(folder / "report.json"), "report_markdown": str(folder / "report.md"), "policy_decision": policy["decision"]}
