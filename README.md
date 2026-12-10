# Aegis Cyber Agent · 综合型自主网络安全智能体

> **让 AI 分析安全任务、调用工具、验证结果，把每一步留下的证据保存下来。**
> Plan. Execute. Observe. Verify.

Aegis Cyber Agent 面向 CTF、授权漏洞研究、安全分析及 AI 攻防评测。当前 V0.1 实现本地任务执行与评测基础：模型提出结构化行动，程序检查权限和预算、执行工具，再把观察交回模型，最终由独立验证器判断结果。

**当前版本：** V0.2-alpha（包版本 0.2.0a1），开发阶段，未发布正式 Release。

**运行环境：** Python 3.11+，运行时仅使用标准库。

**实测范围：** Mock、HTTP 协议替身与安全边界；真实 LLM 尚未实测。

本项目独立于 [secunpack-skills](https://github.com/tance-mang/secunpack-skills)，不强制依赖其知识或实验。

## 适合谁

适合想搭建自己安全 Agent 的开发者、CTF 参与者和授权研究者。从可复现的小任务开始，观察工具选择、失败反馈、预算和验证结果，再逐步扩展专业能力。目前支持编码题、回环 HTTP 响应分析与离线日志题；漏洞发现、Pwn、Reverse、AI 对战和竞赛协议仍在路线图中。

## 离线漏洞研究

无需 API Key 或 Docker：

```bash
python -m aegis_cyber_agent research demo --output runs
```

已支持扫描结果导入、Finding 去重与状态管理、本地漏洞/修复对照、证据关联、项目规则预检查和 Markdown/JSON 报告。验证仅覆盖内置 HTML 靶场，不代表外部目标已验证；真实 LLM 仍为 `not_run`。详见 [使用说明](docs/RESEARCH.md)。

## 快速开始

```bash
git clone https://github.com/tance-mang/aegis-cyber-agent.git
cd aegis-cyber-agent
python -m pip install -e .
aegis-cyber-agent doctor
aegis-cyber-agent domains
aegis-cyber-agent run examples/crypto/task.json
aegis-cyber-agent run examples/forensics/task.json
aegis-cyber-agent benchmark --rounds 2
```

默认使用离线 Mock，不需要 API、Docker、GPU 或 Kali。Mock 根据当前观察执行确定性演示策略，不代表大模型自主解题能力。命令不在 PATH 时，可使用 `python -m aegis_cyber_agent` 替代。

Web 演示使用两个终端：

```bash
# 终端一：只在 127.0.0.1:8765 提供示例页面
aegis-cyber-agent serve examples/web/task.json
# 终端二
aegis-cyber-agent run examples/web/task.json
```

`benchmark` 自动启动和关闭实验服务，生成新的随机题目。`generate work/new-examples` 可生成新样例，不覆盖已有题目。

## 已实现的能力

| 模块 | 当前行为 |
|---|---|
| Runtime | 多步行动、观察反馈、失败恢复、重复行动停止、取消、超时与验证 |
| Domain Plugin | Crypto、Web、Forensics；按输入自动路由或显式指定多个领域 |
| Model Provider | Mock 与 OpenAI-compatible Chat Completions，统一 JSON 行动 |
| Tool Registry | 工作目录文本读取、Base64/Hex/ROT13、线索提取、有限整数运算、回环 HTTP GET |
| 权限 | 目标允许/拒绝名单、工具名单、操作员批准门槛、重定向拒绝 |
| 预算 | 步数、工具次数、HTTP 次数、模型次数、Token 保守预留、时间与估算费用 |
| 验证 | 外部 SHA-256 校验与工具证据检查，错误 Flag 不会标记 solved |
| 记录 | result.json、report.md、trace.jsonl、checkpoint.json；常见凭据脱敏 |
| 恢复 | 保留累计预算和旧记忆，重新观察输入与检查任务授权 |
| 扩展 | Python API、Task/Result JSON Schema、显式信任的领域 entry point |

```mermaid
flowchart LR
    T[Task] --> D[领域策略]
    D --> M[Model Provider]
    M --> P[权限与预算检查]
    P --> A[Tool Action]
    A --> O[Observation]
    O --> M
    M --> V[独立验证]
    V -->|未通过| M
    V -->|通过| R[Result 与报告]
```

目录和设计见 [architecture.md](docs/architecture.md)，外部接入见 [plugin-guide.md](docs/plugin-guide.md)。

## 使用自己的模型

V0.1.1 新增持久化随机题集与同题比较：

```bash
aegis-cyber-agent suite work/eval-suite --rounds 2
aegis-cyber-agent compare work/eval-suite --profiles examples/evaluation/profiles.json
```

支持分别配置 DeepSeek、Qwen 或其他兼容服务；缺少配置的模型标记 not_run，不计入成功率。失败案例、有限重新规划和自动诊断均保留记录。具体变量、兼容选项和结果解释见 [同题评测指南](docs/evaluation.md)，本轮结果见 [V0.1.1 交付记录](docs/V0.1.1.md)。

PowerShell 示例：

```powershell
$env:AEGIS_BASE_URL = "https://your-provider.example/v1"
$env:AEGIS_MODEL = "your-model-id"
# 在本机设置 AEGIS_API_KEY，不提交到 Git。
aegis-cyber-agent run examples/crypto/task.json --provider openai-compatible --timeout 30
```

`.env.example` 是配置说明，不自动加载。适配器使用 `/chat/completions` 和 JSON object 响应，旧接口可加 `--token-parameter max_tokens`。详见 [模型与预算](docs/models.md)。

**真实模型尚未测试：** 环境没有配置凭据。HTTP 协议测试使用本地替身，不代表商业模型已经通过能力或兼容性评测。

## 运行结果与恢复

每次执行使用独立的 `runs/<task-id>-<run-id>/` 目录，失败也写报告。成功退出码为 0，未解出、阻断或配置错误为 2。Ctrl+C 会结束运行并保留记录。

```bash
aegis-cyber-agent run examples/crypto/task.json --resume runs/<previous-run>/checkpoint.json
```

恢复重新读取输入，保留累计调用、时间和工具预算。耗尽预算的任务不会因恢复获得新额度；任务或权限变化时拒绝恢复。Checkpoint 是受信任的本机文件，不接受外部篡改记录。

## 测试

```bash
python -m unittest discover -s tests -v
python scripts/validate_docs.py
```

运行记录与限制见 [TESTING.md](docs/TESTING.md)。随机题和错误候选测试用于暴露硬编码答案，不是对任意策略的形式化证明。

## 安全边界

V0.1 网络工具只访问明确允许的**字面量回环 IP 与端口**，不访问公网或任意内网。允许名单粒度为 origin，不是路径。模型 API 是单独配置的数据出口，任务文字和观察会发送到所选服务。

不执行任意 Python 或 Shell，没有通用代码沙箱。第三方 Python 插件需要显式信任，会以当前进程权限运行；不可信插件暂不支持。工作目录只放挑战材料，验证配置和输出放在外部。详见 [SECURITY.md](SECURITY.md)。

## 更新与贡献

交付对照见 [DELIVERY.md](docs/DELIVERY.md)，历史见 [CHANGELOG.md](CHANGELOG.md)，贡献见 [CONTRIBUTING.md](CONTRIBUTING.md)，后续方向见 [roadmap.md](docs/roadmap.md)。

许可证仍未选定，当前不授予额外的开源使用许可。[MIT 与 Apache-2.0 对照](docs/license-options.md) 已提供，等待所有者选择，不擅自添加 LICENSE。
