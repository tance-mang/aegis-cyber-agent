# 更新日志

## Unreleased

### V0.2-alpha — 离线漏洞研究

- 新增 Nuclei/HTTP/HAR 导入、统一 Finding、状态历史和脱敏证据校验。
- 新增内置 HTML 漏洞/修复对照、结构化项目规则预检查及 Markdown/JSON 草稿。
- 新增无 API、无 Docker 的 research demo。
- 修复 Mock 对 Base64 后 Hex 观察停止的问题；保留旧失败记录，不作为真实 AI 成绩。


### V0.1.1 — 真实模型评测准备与可靠性

- 新增持久化随机题集、同题多模型比较、独立工作区副本、失败全集与未执行状态。
- 增强响应解析、有限格式纠错、限流退避、诊断分类和缺失用量处理。
- 修复多次恢复时累计工具预算未完整继承的问题。
- 新增 DeepSeek/Qwen 配置说明、首次安装验证和许可证选择对照；未配置真实模型时不虚构成绩。

### Added

- V0.1 Python 包、CLI、Python API 和 Task/Result JSON Schema。
- 具有权限预算、失败反馈、取消、超时、独立验证与检查点恢复的执行循环。
- Crypto/Web/Forensics、有限只读工具、Mock 与 OpenAI-compatible Provider。
- 随机本地评测、可安装插件示例、运行报告、脱敏和跨平台 CI 配置。
- 实施审计、交付对照及真实测试记录；真实 LLM 仍因缺少配置未测。

### Changed

- 2026-12-03：AegisForge 更名为 Aegis Cyber Agent，仓库名改为 aegis-cyber-agent；保留原仓库提交历史。
- 同步项目简介、Topics、README 链接与更新后的 V0.1 待实施规范。

### Added

- 建立独立的 AegisForge 项目说明。
- 记录架构、V0.1 验收范围、路线图与安全设计要求。
- 明确项目筹建状态及尚未进行的运行测试。
