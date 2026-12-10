# 离线漏洞研究工作流

V0.2-alpha 在现有 Agent 旁增加确定性研究流程，Python 3.11+、标准库即可运行，不构造模型 Provider，不读取 API Key。导入扫描器观察，整理 Finding，使用自带回环靶场做有限验证，再输出有证据引用的报告草稿。

## 一条命令跑通

```bash
python -m pip install -e .
python -m aegis_cyber_agent research demo --output runs
```

命令临时启动 127.0.0.1 随机端口服务，生成两条重复的示例 Nuclei 记录，去重成一个 Finding，对漏洞与修复端点各发送两次随机的非脚本 HTML 标记，保存请求、响应、对照判断与 SHA-256 证据，检查示例规则，输出 Markdown、JSON 和 SQLite 数据库，然后关闭服务。没有 Docker、API、Nuclei 安装要求；本命令没有执行扫描器。示例规则不属于真实赏金项目，也没有奖励。

`validated` 仅表示这个本地实例的 HTML 输出未转义得到证实。它不证明 JavaScript 执行、原始公网目标有漏洞、实际业务影响或高危等级。报告仍是 `manual_review`，严重等级保持 `unknown`。

## 导入自己的记录

```bash
python -m aegis_cyber_agent research --db runs/research.sqlite3 import examples/research/nuclei.jsonl --format nuclei
python -m aegis_cyber_agent research --db runs/research.sqlite3 list
# 将 FINDING_ID 替换为上一条输出的 ID
python -m aegis_cyber_agent research --db runs/research.sqlite3 show FINDING_ID
python -m aegis_cyber_agent research --db runs/research.sqlite3 analyze FINDING_ID
python -m aegis_cyber_agent research --db runs/research.sqlite3 reproduce FINDING_ID
python -m aegis_cyber_agent research --db runs/research.sqlite3 rules FINDING_ID --rules examples/research/rules.json
python -m aegis_cyber_agent research --db runs/research.sqlite3 report FINDING_ID --rules examples/research/rules.json --output runs/reports
```

`reproduce` 只接受 `html_injection` 或 `cwe-79` 假设，创建一个关联的本地 Finding，不改变原目标状态。对 CWE-79 也只演示 HTML 输出转义，不能得出 XSS 已验证的结论。使用返回的本地 ID 生成其报告；使用原 ID 则生成原始观察的待验证报告。不支持的类型明确报错，不随意套用验证器。

| 格式 | 输入 |
|---|---|
| nuclei | JSON 对象、数组或 JSONL；`template-id`、`matched-at`/`host`、`info`；保留 request/response 与源文件哈希 |
| http-json | 对象、数组或 JSONL，`request`、`response` 为 HTTP/1 原文字符串，可指定 `url` |
| http-raw | 单个 HTTP/1 请求后紧跟 HTTP/1 响应，包含 Host；没有显式 URL 时按 http 推导 |
| har | `log.entries` 的 request/response；支持 UTF-8 文本和 Base64 编码响应体 |

HTTPS 原始捕获请使用 `http-json` 的显式 `url` 或 HAR。HTTP/2 帧、二进制取证包、压缩封装与大型文件不支持。单文件限 8 MiB、最多 10000 条；导入不联网、不执行模板，文件内任何记录不合法则整批回滚。格式参考 [Nuclei ResultEvent](https://pkg.go.dev/github.com/projectdiscovery/nuclei/v3/pkg/output) 与 [HAR 1.2](https://github.com/ahmadnassri/har-spec/blob/master/versions/1.2.md)。

## 状态与证据

统一格式见 [Finding Schema](../schemas/finding.schema.json)。按规范化目标 URL、漏洞类型和检测器去重，保留普通查询参数值；跨模板不自动合并。Nuclei 的首个 CWE 用于分类，缺失则 `unknown`；分析仅整理现有证据与待验证事项，不是 LLM 推理或通用漏洞识别。

- `suspected`：导入默认状态，扫描器自报 validated 不采信。
- `validated`：仅由内置验证器写入，要求两个随机标记和修复版本对照成立。
- `inconclusive`：验证请求失败或证据不一致。
- `false_positive`：这条特定假设未复现；人工标记需理由。
- `blocked`：本地实例身份不符，或研究者记录阻塞原因。

```bash
python -m aegis_cyber_agent research status FINDING_ID inconclusive --reason "缺少独立验证证据"
python -m aegis_cyber_agent research evidence FINDING_ID notes.txt
```

手工附件仅为 `manual_unverified`，不能自动提升为 validated。状态变更有历史，重新导入不覆盖人工状态。常见凭据被脱敏，哈希校验针对脱敏副本；原始文件只保存来源哈希，不复制到报告。脱敏不能保证移除任意业务秘密，分享前仍需检查。SQLite 和本地 SDK 处于操作员信任边界内，哈希能发现意外修改，不能抵抗能重写数据库及哈希的攻击者。

## 项目规则与报告

用户需把项目实际规则整理为 [规则模板](../examples/research/rules.json)：填写来源 URL、复核日期、有效截止日期，以及允许/排除目标、排除/接受类型、奖励限制。工具不抓取规则网页，也不证明操作者填写的来源真实或仍有效。示例故意过期，必须人工复核，不能当作平台许可。

范围匹配采用精确 origin 与路径段前缀，拒绝项优先。通配符、百分号路径与点段等不能可靠解释的表达式返回 unknown。类型使用精确字符串；未明确接受不等于接受。五项分别输出：范围、排除类型、严重等级证据、接受类型、奖励资格限制。来源缺失、日期过期或未来日期必须人工复核。`--as-of YYYY-MM-DD` 只用于历史审计；日常默认使用 Asia/Shanghai 当前日期，每次报告重新检查规则。

报告包含描述、验证步骤、完整证据、状态历史、业务影响、严重等级依据、修复建议及未知事项。HTML 转义检测不足以计算 CVSS 或奖励，当前这两项不自动确定。没有平台提交功能。CLI 退出 0 表示操作完成，需读取 JSON 内的 Finding 状态与 `policy_decision`；输入错误退出 2。

## 边界与后续验收

当前只有一种内置 HTML 输出验证器。仅绑定回环地址，实例随机 nonce，复用现有受限 HTTP 工具；每次最多 4 次验证请求、10 秒上下文预算，不访问导入的公网地址。不是通用扫描或自动渗透工具。无需单独部署靶场；扩展其他漏洞类型需另写隔离实验与漏洞/修复对照测试。

真实模型能力仍为 `not_run`。后续得到操作员明确决定后，使用既有 Provider、未见任务与隔离验证器，对比同题 Mock/协议替身/真实模型，保留所有失败、工具轨迹、用量和费用。离线报告成功不计入真实 AI 成绩。
