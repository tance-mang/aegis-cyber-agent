# 验证记录

## 2026-12-10 V0.2-alpha

[本轮交付与实际证据](V0.2-alpha.md)。真实模型按决定不执行；旧失败与修复后的同题结果分别保留。


## 2026-12-04 V0.1.1

本轮采用独立证据目录，不覆盖下面的 V0.1 记录。详见 [V0.1.1 交付结果](V0.1.1.md) 与 [命令清单](evidence/v0.1.1/manifest.json)。全新 venv 安装、离开源码目录运行示例和 CLI 均成功；同题集 Mock 6/8、协议替身 8/8，DeepSeek/Qwen 缺配置未执行。无真实 LLM 成绩。

新增响应兼容、修正预算、失败类别、缺配置、同题对比、失败保留、题集防改、跨系统换行及多次恢复计数测试。Windows 符号链接创建限制仍单独标注跳过。最终日志：[tests-final.txt](evidence/v0.1.1/tests-final.txt)。

## 2026-12-03 本地验收

环境：Windows、Python 3.13.5，Asia/Shanghai。基线为 4475f523dd59d632321b20b821dd24815c549369，加本次实施工作区。完整命令、退出码和时间见 [manifest.json](evidence/manifest.json)。所有日志来自真实执行，公开副本仅匿名化本机路径。

| 检查 | 结果 | 原始输出 |
|---|---|---|
| unittest 单元/集成/安全/协议测试 | 48 项：47 通过、1 跳过；退出 0 | [unit-integration.txt](evidence/unit-integration.txt) |
| 安装后的 CLI --help、doctor、domains | 全部退出 0 | [help](evidence/cli-help.txt)、[doctor](evidence/doctor.txt)、[domains](evidence/domains.txt) |
| Crypto CLI 端到端 | solved、验证通过 | [crypto-e2e.txt](evidence/crypto-e2e.txt) |
| Forensics→Crypto CLI 端到端 | solved、验证通过 | [forensics-e2e.txt](evidence/forensics-e2e.txt) |
| 三轮随机 benchmark | 9/9 solved、9 个有效 Flag、0 工具错误 | [benchmark.txt](evidence/benchmark.txt) |
| 文档相对文件链接 | 通过，退出 0 | [docs-links.txt](evidence/docs-links.txt) |
| Web CLI 服务、安装插件与 Schema | 实际 Web 请求解题、entry point 加载解题、Schema 验证通过 | [extra-checks.txt](evidence/extra-checks.txt) |

样例执行产物：[trace.jsonl](evidence/sample-trace.jsonl)、[report.md](evidence/sample-report.md)、[result.json](evidence/sample-result.json)。它们来自本次随机 Forensics 运行，不是手写效果示意。

安装已实际执行 `python -m pip install -e .`；示例插件安装执行 `python -m pip install --no-deps --no-build-isolation -e examples/plugin`。额外使用当前环境的 jsonschema 验证 Draft 2020-12 合同、三个任务样例与实际 Result；jsonschema 不是运行时依赖。

跳过项是 Windows 当前权限不允许创建符号链接。路径穿越、绝对路径越界、授权拒绝、重定向、工具参数、预算、超时、取消、凭据脱敏、错误候选和答案不进入模型上下文均有测试覆盖。

## 测试分类与可复现命令

- `python -m unittest discover -s tests -v`：单元、集成、边界和协议替身测试。
- `aegis-cyber-agent benchmark --rounds 3`：随机生成 Crypto/Web/Forensics 三类新题；Web 启动真实回环服务。
- `python scripts/record_validation.py`：保存一轮本地命令输出与样例产物，刷新 docs/evidence。
- GitHub Actions：Ubuntu/Windows × Python 3.11/3.13。远程结果单独记录，不从本地结果推断。

OpenAI-compatible 测试使用本地 HTTP 服务替身，真实发送请求并运行工具循环，但没有真实 LLM 推理。Mock Token 为 0；协议替身用量是测试数据，不计入真实模型成绩。

## GitHub Actions 验收

实现提交 `9e839107cc65b1ae8181a8de9b4b34cd48a9c78d` 的 [main 分支 CI](https://github.com/tance-mang/aegis-cyber-agent/actions/runs/47125747275) 已完成，Ubuntu/Windows × Python 3.11/3.13 四组任务全部成功。每组执行安装、测试、文档链接检查与两轮随机 benchmark。状态快照见 [github-actions.json](evidence/github-actions.json)。

同一实现从 Git 提交导出的干净目录也已完成 Crypto 示例和 48 项测试（本机 1 项符号链接创建跳过），确认不依赖未提交文件。

## 未验证范围

真实模型端到端因未配置 AEGIS_MODEL/AEGIS_API_KEY 而未运行，无商业模型成功率、实际 Token 或费用结论。未测试任意 CTF 泛化、漏洞发现、对战、非回环网络目标、不可信插件隔离或任意代码执行；这些不属于当前已交付能力。

## 历史

2026-11-30 仓库初始化时只有文档，没有程序测试或真实模型测试。本次记录不追溯改写历史成绩。
