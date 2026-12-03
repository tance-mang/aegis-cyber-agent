# Aegis Cyber Agent · 综合型自主网络安全智能体

> **让 AI 分析安全任务、调用工具、验证结果，把每一步留下的证据保存下来。**
> Plan. Execute. Observe. Verify.

Aegis Cyber Agent 是一个正在筹建的自主网络安全 Agent 项目，面向 CTF 参与者、授权安全研究者和 Agent 开发者。目标是在本地实验或明确授权的环境中，让模型根据工具反馈持续调整行动，输出可复核的结果和执行记录。

**当前阶段：** 项目初始化，尚未实现 Agent Runtime  
**首个里程碑：** V0.1 本地多领域任务闭环  
**计划技术栈：** Python 3.11+，CLI / Python SDK / JSON  
**文档语言：** 中文

## 为什么做这个项目

从模型给出分析建议，到真正执行任务，中间还缺少工具调度、权限检查、失败处理和结果验证。这个项目准备把这些环节连起来，让每次运行都能回答：做了什么、依据是什么、结果是否通过验证、消耗了多少资源。

项目独立于 [secunpack-skills](https://github.com/tance-mang/secunpack-skills) 开发。SecUnpack 负责安全知识与教学实验；Aegis Cyber Agent 负责任务执行与评测。未来可以选用前者的知识资料，但不将其作为启动依赖。

## 从这里开始

当前仓库提供开发说明，尚无安装包、可执行 CLI 或演示成绩。

```bash
git clone https://github.com/tance-mang/aegis-cyber-agent.git
cd aegis-cyber-agent
```

先阅读 [架构设计](docs/architecture.md)，再按 [V0.1 开发与验收](docs/v0.1-spec.md) 实施。后续功能范围见 [路线图](docs/roadmap.md)。

## 能力与当前状态

| 模块 | V0.1 目标 | 当前状态 |
|---|---|---|
| Runtime | 多步规划、执行、观察、验证与调整 | 计划中 |
| 专业模块 | Crypto、Web 插件与离线 Forensics 案例 | 计划中 |
| 模型适配 | 离线 Mock、可配置的 OpenAI-compatible API | 计划中 |
| 工具 | 工作目录文件读取、本地 HTTP、受限计算 | 计划中 |
| 权限与预算 | 目标范围、步骤、时间、模型调用与 Token 限额 | 计划中 |
| 结果与记录 | 独立验证、JSON 轨迹、Markdown 报告、脱敏 | 计划中 |
| 外部扩展 | 公开任务结构与领域插件接口 | 计划中 |

不要求自行训练模型，不强制 GPU、云服务器、Docker 或完整 Kali 环境。离线 Mock 用于验证程序流程，真实模型的自主推理能力需要单独评测。

## 计划中的执行流程

```mermaid
flowchart LR
    T[Task] --> P[Plan]
    P --> G[权限与预算检查]
    G --> A[Tool Action]
    A --> O[Observation]
    O --> E[独立验证]
    E -->|继续| P
    E -->|结束| R[Result 与运行记录]
```

## 首批任务

| 场景 | 输入 | 验收依据 |
|---|---|---|
| Crypto | 动态生成的编码题 | 解码结果通过独立 Flag 校验 |
| Web | 本机实验服务的 HTTP 响应 | 从实际响应获得证据并验证 Flag |
| Forensics | 离线日志 | 组合线索得到经验证的结果 |

这些是待实现的验收场景，目前没有运行截图、成功率或真实模型成绩。

## 测试与记录

验证状态见 [docs/TESTING.md](docs/TESTING.md)。后续分别记录程序测试、Mock 端到端运行和真实模型运行，保留命令、环境、原始输出及失败原因。模型声称完成不能替代确定性验证。

## 安全边界

运行目标必须处于明确授权范围。权限检查需要由程序执行；模型提示词不能充当隔离机制。详细设计要求见 [SECURITY.md](SECURITY.md)。当前尚无已实现的沙箱或权限防护能力。

## 更新与贡献

日常变化记录在 [CHANGELOG.md](CHANGELOG.md)。贡献方式见 [CONTRIBUTING.md](CONTRIBUTING.md)。优先欢迎可复现的本地任务、工具适配和失败案例。

## 许可证

许可证尚未选定，当前不授予额外的开源使用许可。正式发布前确认许可证及第三方依赖要求。
