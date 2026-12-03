# 架构与实际实现

V0.1 使用一个 Runtime、领域注册表、工具注册表和可替换 Provider。

| 文件 | 责任 |
|---|---|
| aegis_cyber_agent/schema.py | Task/Result、输入验证与验证信息隔离 |
| aegis_cyber_agent/runtime.py | 多步循环、权限预算、取消、恢复与独立验证 |
| aegis_cyber_agent/models.py | Mock、OpenAI-compatible 与行动校验 |
| aegis_cyber_agent/domains.py | 领域注册、发现与显式信任加载 |
| aegis_cyber_agent/tools.py | 参数检查与只读工具 |
| aegis_cyber_agent/recording.py | 脱敏、事件流、检查点与报告 |
| aegis_cyber_agent/benchmarks.py | 随机样例、回环服务与评测 |
| aegis_cyber_agent/cli.py | CLI 与配置反馈 |
| schemas / examples / tests | 交换结构、示例与测试 |

任务输入在运行前再次验证。显式 category 可指定多个领域；auto 根据输入路由：path 启用 Forensics 与 Crypto，url 启用 Web，text 或 encoding 启用 Crypto。这是确定性规则，不声称支持任意自然语言分类。

Provider 返回 tool、submit 或 stop 行动。Runtime 取任务工具名单与领域工具集合的交集，执行前检查预算。工具错误作为观察反馈；临时 API 错误最多重试两次；相同行动第三次出现时停止。

候选须同时通过外部 SHA-256、领域格式与工具证据检查。模型不能自行宣布 solved。协议支持 pending、running、solved、failed、inconclusive、blocked、timeout、cancelled。

检查点记录已执行步骤、验证事实、被拒候选、当前计划、待解问题、失败和累计用量。恢复要求相同任务指纹、模型和授权；重新观察环境，不采用旧观察或重放旧动作。目前内置工具均只读。

Runtime 在等待时检查墙钟期限和取消；Python 工作线程不是沙箱。取消后已发出的请求可能等到 socket 超时才退出，不能撤销供应商计费。未来有副作用的工具须另行设计隔离、幂等和恢复机制。

JSON Schema 表达交换格式；Python 额外检查目录、工作区隔离和大小限制。第三方接口不依赖供应商专用消息格式。
