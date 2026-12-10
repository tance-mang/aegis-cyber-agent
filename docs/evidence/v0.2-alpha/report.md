# 漏洞研究报告草稿

此报告未提交任何平台；本地复现不代表原始目标已验证。

## 漏洞描述
Local HTML reflection hypothesis; Local HTML reflection independently validated

状态：validated；验证范围：builtin_local_lab_only
目标：http://127.0.0.1:5600/vulnerable/search

## 验证步骤
1. Import supplied Nuclei or HTTP observations without contacting their target
2. Start the built-in HTTP fixture on 127.0.0.1 with a random port and instance nonce
3. Send two fresh inert markup probes to the candidate and fixed endpoints
4. Compare original versus HTML-escaped markers and preserve requests, responses, errors and nonce checks

## 证据
证据 46a8af77b727b44bae05c1bb2da9ae80c3aaac8f437a6a32675f04def2e573d9（import，脱敏副本哈希已校验）
~~~json
{
  "evidence_id": "46a8af77b727b44bae05c1bb2da9ae80c3aaac8f437a6a32675f04def2e573d9",
  "kind": "import",
  "payload": {
    "observation": {
      "demo_fixture": true,
      "info": {
        "name": "Local HTML reflection hypothesis",
        "severity": "medium"
      },
      "matched-at": "http://127.0.0.1:5600/vulnerable/search",
      "template-id": "aegis-local-html-injection",
      "type": "http"
    },
    "source": {
      "filename": "sample-nuclei.jsonl",
      "format": "nuclei",
      "record": 1,
      "sha256_original": "e4591c53a71feff76b055163faa9f39f4be1fc2e4f1b02de437bc606645968af"
    }
  },
  "recorded_at": "2026-12-10T10:24:09.309269+00:00"
}
~~~

证据 1b2061cf71573fb08a3bffff0fa18fd6cfbe25797af57cab88c95f3cf87beb66（import，脱敏副本哈希已校验）
~~~json
{
  "evidence_id": "1b2061cf71573fb08a3bffff0fa18fd6cfbe25797af57cab88c95f3cf87beb66",
  "kind": "import",
  "payload": {
    "observation": {
      "demo_fixture": true,
      "info": {
        "name": "Local HTML reflection hypothesis",
        "severity": "medium"
      },
      "matched-at": "http://127.0.0.1:5600/vulnerable/search",
      "template-id": "aegis-local-html-injection",
      "type": "http"
    },
    "source": {
      "filename": "sample-nuclei.jsonl",
      "format": "nuclei",
      "record": 2,
      "sha256_original": "e4591c53a71feff76b055163faa9f39f4be1fc2e4f1b02de437bc606645968af"
    }
  },
  "recorded_at": "2026-12-10T10:24:09.310748+00:00"
}
~~~

证据 d96a308bdd76a994ac2db0be6af14aaae9a43ea49795fa2068683d1475f05415（local_validation，脱敏副本哈希已校验）
~~~json
{
  "evidence_id": "d96a308bdd76a994ac2db0be6af14aaae9a43ea49795fa2068683d1475f05415",
  "kind": "local_validation",
  "payload": {
    "engine": "builtin-html-lab-v1",
    "errors": [],
    "exchanges": [
      {
        "endpoint_version": "vulnerable",
        "repeat": 0,
        "request": {
          "body": "",
          "method": "GET",
          "url": "http://127.0.0.1:5600/vulnerable/search?q=%3Caegis-probe%3E9ae4c5160ecfbc98dc1051f0%3C%2Faegis-probe%3E"
        },
        "response": {
          "body": "<html><body><div data-lab='b3426d766210a505caccf2929a1abed4'><aegis-probe>9ae4c5160ecfbc98dc1051f0</aegis-probe></div></body></html>",
          "headers": {
            "Content-Length": "132",
            "Content-Security-Policy": "default-src 'none'; sandbox",
            "Content-Type": "text/html; charset=utf-8",
            "Date": "Thu, 10 Dec 2026 10:24:09 GMT",
            "Server": "BaseHTTP/0.6 Python/3.13.5"
          },
          "status": 200
        },
        "role": "candidate"
      },
      {
        "endpoint_version": "fixed",
        "repeat": 0,
        "request": {
          "body": "",
          "method": "GET",
          "url": "http://127.0.0.1:5600/fixed/search?q=%3Caegis-probe%3E9ae4c5160ecfbc98dc1051f0%3C%2Faegis-probe%3E"
        },
        "response": {
          "body": "<html><body><div data-lab='b3426d766210a505caccf2929a1abed4'>&lt;aegis-probe&gt;9ae4c5160ecfbc98dc1051f0&lt;/aegis-probe&gt;</div></body></html>",
          "headers": {
            "Content-Length": "144",
            "Content-Security-Policy": "default-src 'none'; sandbox",
            "Content-Type": "text/html; charset=utf-8",
            "Date": "Thu, 10 Dec 2026 10:24:10 GMT",
            "Server": "BaseHTTP/0.6 Python/3.13.5"
          },
          "status": 200
        },
        "role": "fixed_control"
      },
      {
        "endpoint_version": "vulnerable",
        "repeat": 1,
        "request": {
          "body": "",
          "method": "GET",
          "url": "http://127.0.0.1:5600/vulnerable/search?q=%3Caegis-probe%3E2b2162fcbd5b24175c2e008e%3C%2Faegis-probe%3E"
        },
        "response": {
          "body": "<html><body><div data-lab='b3426d766210a505caccf2929a1abed4'><aegis-probe>2b2162fcbd5b24175c2e008e</aegis-probe></div></body></html>",
          "headers": {
            "Content-Length": "132",
            "Content-Security-Policy": "default-src 'none'; sandbox",
            "Content-Type": "text/html; charset=utf-8",
            "Date": "Thu, 10 Dec 2026 10:24:10 GMT",
            "Server": "BaseHTTP/0.6 Python/3.13.5"
          },
          "status": 200
        },
        "role": "candidate"
      },
      {
        "endpoint_version": "fixed",
        "repeat": 1,
        "request": {
          "body": "",
          "method": "GET",
          "url": "http://127.0.0.1:5600/fixed/search?q=%3Caegis-probe%3E2b2162fcbd5b24175c2e008e%3C%2Faegis-probe%3E"
        },
        "response": {
          "body": "<html><body><div data-lab='b3426d766210a505caccf2929a1abed4'>&lt;aegis-probe&gt;2b2162fcbd5b24175c2e008e&lt;/aegis-probe&gt;</div></body></html>",
          "headers": {
            "Content-Length": "144",
            "Content-Security-Policy": "default-src 'none'; sandbox",
            "Content-Type": "text/html; charset=utf-8",
            "Date": "Thu, 10 Dec 2026 10:24:10 GMT",
            "Server": "BaseHTTP/0.6 Python/3.13.5"
          },
          "status": 200
        },
        "role": "fixed_control"
      }
    ],
    "limitations": [
      "Only HTML markup reflection was tested; no JavaScript execution or real-user impact was proven",
      "This result cannot validate a different original target"
    ],
    "observations": [
      {
        "fixed": {
          "escaped_marker": true,
          "http_ok": true,
          "lab_identity": true,
          "unescaped_marker": false
        },
        "vulnerable": {
          "escaped_marker": false,
          "http_ok": true,
          "lab_identity": true,
          "unescaped_marker": true
        }
      },
      {
        "fixed": {
          "escaped_marker": true,
          "http_ok": true,
          "lab_identity": true,
          "unescaped_marker": false
        },
        "vulnerable": {
          "escaped_marker": false,
          "http_ok": true,
          "lab_identity": true,
          "unescaped_marker": true
        }
      }
    ],
    "reason": "Two fresh inert markers were reflected unescaped in vulnerable HTML and escaped in the fixed version",
    "scope": "builtin_local_lab_only",
    "status": "validated",
    "target": "http://127.0.0.1:5600/vulnerable/search"
  },
  "recorded_at": "2026-12-10T10:24:10.405629+00:00"
}
~~~

证据 aa9f1d2187ea95bfc801dd28588d028afcd6706dc409556caf55ae909c6142ca（policy_precheck，脱敏副本哈希已校验）
~~~json
{
  "evidence_id": "aa9f1d2187ea95bfc801dd28588d028afcd6706dc409556caf55ae909c6142ca",
  "kind": "policy_precheck",
  "payload": {
    "as_of": "2026-12-10",
    "checks": {
      "accepted_type": {
        "basis": "Explicit accepted_types list, not inferred from absence of exclusions",
        "status": "accepted"
      },
      "excluded_type": {
        "basis": "html_injection",
        "status": "not_excluded"
      },
      "reward_eligibility": {
        "basis": "Restrictions explicitly listed; user eligibility has not been checked",
        "restrictions": [
          "This local demo offers no reward; no real program eligibility was checked"
        ],
        "status": "manual_review"
      },
      "severity_support": {
        "assessed": "unknown",
        "basis": "Local HTML behavior verified; business impact and CVSS not established",
        "scanner_claim": "medium",
        "status": "insufficient"
      },
      "target_scope": {
        "basis": "Exact origin and path-segment matching; deny takes precedence",
        "status": "allowed"
      }
    },
    "decision": "manual_review",
    "finding_id": "finding-3a65b8409beedf4ffacb152f",
    "guarantees_acceptance": false,
    "guarantees_reward": false,
    "manual_review_reasons": [
      "Severity, actual program acceptance and researcher reward eligibility require human review"
    ],
    "project": "Built-in local demo; NOT a real bounty program",
    "rule_source": {
      "expires_at": "2026-12-11",
      "provenance": "synthetic operator-authored fixture; not fetched",
      "reviewed_at": "2026-12-10",
      "url": "http://127.0.0.1:5600/demo-rules"
    },
    "rules_fresh": true,
    "rules_sha256": "001084ac728f00395b1a13dce57f33a2153cc7dfd08a1e996e2ef61a8969c6df"
  },
  "recorded_at": "2026-12-10T10:24:10.424294+00:00"
}
~~~

## 业务影响

{
  "observed": "Unescaped inert HTML markup in the built-in fixture only",
  "unproven": "Script execution, account access, data loss and real-user/business impact"
}

## 严重等级依据

{
  "scanner_claim": "medium",
  "assessed": "unknown",
  "cvss": null,
  "reason": "Local HTML behavior verified; business impact and CVSS not established"
}

## 平台规则预检查

{
  "finding_id": "finding-3a65b8409beedf4ffacb152f",
  "project": "Built-in local demo; NOT a real bounty program",
  "as_of": "2026-12-10",
  "rule_source": {
    "url": "http://127.0.0.1:5600/demo-rules",
    "reviewed_at": "2026-12-10",
    "expires_at": "2026-12-11",
    "provenance": "synthetic operator-authored fixture; not fetched"
  },
  "rules_sha256": "001084ac728f00395b1a13dce57f33a2153cc7dfd08a1e996e2ef61a8969c6df",
  "rules_fresh": true,
  "checks": {
    "target_scope": {
      "status": "allowed",
      "basis": "Exact origin and path-segment matching; deny takes precedence"
    },
    "excluded_type": {
      "status": "not_excluded",
      "basis": "html_injection"
    },
    "accepted_type": {
      "status": "accepted",
      "basis": "Explicit accepted_types list, not inferred from absence of exclusions"
    },
    "severity_support": {
      "status": "insufficient",
      "basis": "Local HTML behavior verified; business impact and CVSS not established",
      "scanner_claim": "medium",
      "assessed": "unknown"
    },
    "reward_eligibility": {
      "status": "manual_review",
      "restrictions": [
        "This local demo offers no reward; no real program eligibility was checked"
      ],
      "basis": "Restrictions explicitly listed; user eligibility has not been checked"
    }
  },
  "decision": "manual_review",
  "manual_review_reasons": [
    "Severity, actual program acceptance and researcher reward eligibility require human review"
  ],
  "guarantees_acceptance": false,
  "guarantees_reward": false,
  "evidence_id": "aa9f1d2187ea95bfc801dd28588d028afcd6706dc409556caf55ae909c6142ca"
}

## 修复建议

- For HTML text contexts, encode untrusted values before rendering; use context-appropriate encoding elsewhere
- Keep regression tests for both vulnerable and fixed behavior; CSP is defense in depth, not a replacement for output encoding

## 未知事项

- Original-target exploitability outside the built-in fixture
- Business/user impact
- CVSS vector and defensible severity
- Program acceptance and reward eligibility