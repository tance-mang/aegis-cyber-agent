# V0.1 交付对照

2026-12-03，Asia/Shanghai。实施前基线见 [AUDIT.md](AUDIT.md)。本次从已有文档仓库增量加入可运行代码；原仓库历史与已经完成的更名保留。

| 方案要求 | 实际交付与限制 |
|---|---|
| 完整更名 | 远程 aegis-cyber-agent；distribution/CLI 同名；import 为 aegis_cyber_agent；旧名仅在历史/迁移说明中 |
| Runtime | 模型行动、工具执行、观察反馈、独立验证、多步与重新规划；Mock 仅演示，真实 LLM 未测 |
| 多领域 | Crypto、Web、Forensics；日志提取→解码跨领域案例；auto 是输入规则路由 |
| 失败恢复 | 工具错误反馈、临时 API 最多两次重试、重复行动停止、超时/取消、失败报告 |
| 插件 | 完整领域元数据与方法、注册、entry point 发现/显式信任加载、可安装示例 |
| 模型 | Mock 与可配置 OpenAI-compatible；本地协议替身测通，未实际接入商业模型 |
| 工具 | 文件、文本、编码、日志、有限整数计算、回环 HTTP；任意代码执行禁用 |
| 权限 | Allowed/Denied Targets、Allowed Tools、Max Requests、Approval Required；仅回环地址 |
| 数据结构 | Python Task/Result 与公开 JSON Schema；当前输出只支持 Flag |
| 独立验证 | 摘要不进入模型上下文，验证文件在 workspace 外；检查工具证据，随机未见题与错误候选测试 |
| 记忆与恢复 | 保存计划、步骤、验证事实、被拒假设、问题和失败；恢复保留预算、重新检查授权并刷新观察 |
| 成本 | 模型/工具次数、步数、时间、保守 Token 预留与费用估算；未知价格为 null；非供应商账单硬限额 |
| 报告 | result.json、report.md、trace.jsonl、checkpoint.json；失败也输出，常见凭据脱敏 |
| 外部接入 | CLI、Python API、JSON、领域/模型/工具接口；MCP/A2A 仍为后续 |
| 评测 | 每轮 Crypto/Web/Forensics 新题，成功数、有效 Flag、步骤、错误、时间、Token、成本与阻断汇总 |
| 文档/自动化 | README、架构、模型配置、插件指南、安全说明、测试记录、路线图、CI |

## 验证状态

真实命令和输出见 [TESTING.md](TESTING.md)，原始记录保存在 docs/evidence。测试通过仅证明这些案例和边界，没有宣称能自动解决任意 CTF 或发现真实漏洞。

## 未实现或未验证

- 真实 LLM 端到端：缺少 AEGIS_API_KEY/AEGIS_MODEL 等配置，未测试，无法给出自主推理能力结论。
- 当前 Windows 本地符号链接创建受限，对应测试跳过；Linux CI 执行该路径，结果以 Actions 为准。
- 不提供任意代码沙箱、非回环网络测试或不可信 Python 插件隔离。原方案允许无法可靠隔离时禁用代码执行。
- 恢复是受信任本地检查点加重新观察，不提供跨机防篡改或副作用工具事务恢复。
- 精确供应商 Token 计费、任意任务分类、自动漏洞发现、MCP/A2A、AI 对战、可视化与奖金平台提交不在本次可验证范围。
- 原仓库无 LICENSE；遵循不擅自改许可证的要求，保持未选定。

下一步优先配置模型并用同一随机题集测量真实 LLM 表现，随后针对失败案例增强策略，再引入 V0.2 授权研究能力。

## 修改文件范围

新增 pyproject.toml、.env.example、aegis_cyber_agent/*.py、schemas/*.json、examples/、tests/、scripts/ 与 .github/workflows/tests.yml；更新 README、SECURITY、CHANGELOG、架构与路线图；新增审计、模型、插件、交付与测试证据文档。
