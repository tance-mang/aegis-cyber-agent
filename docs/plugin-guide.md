# Python API 与插件开发

```python
from aegis_cyber_agent import Agent, Task
task = Task.load("examples/crypto/task.json")
result = Agent().run(task, output="runs")
print(result.status, result.artifact_paths)
```

Task 文件必须在工具 workspace 外，相对 workspace 按 Task 文件目录解析。契约见 [Task Schema](../schemas/task.schema.json) 与 [Result Schema](../schemas/result.schema.json)。不要将答案明文放入 description、inputs 或可读挑战目录。

## Domain Plugin

包含 name、version、supported_tasks、capabilities、required_tools、safety_policy，以及 task_handler 和 result_validator。领域验证只作辅助，最终 solved 仍由 Runtime 独立验证。

可运行示例见 [training_domain.py](../examples/plugin/training_domain.py)：

```bash
python -m pip install -e examples/plugin
aegis-cyber-agent domains
aegis-cyber-agent run path/to/task.json --trusted-plugin training
```

该任务 category 设为 training。发现使用 aegis_cyber_agent.domains entry point，不导入插件；加载需明确声明信任。Python 插件以当前进程权限运行，不支持不可信插件隔离。

SDK 使用 DomainRegistry.register()，或 load(name, trusted=True)。自定义领域暂时使用显式 category，自动路由仅覆盖内置规则。

## Model Provider

实现 name、model、price_per_million、secrets、reservation(context)、next_action(context, timeout)。返回 ModelReply(action, usage, model)，usage 包含非负整数 tokens 与 estimated。临时错误用 ModelError(message, transient=True)，不要包含敏感响应正文。

```json
{"type":"tool","tool":"decode","arguments":{"text":"...","encoding":"base64"},"plan":"解码已有线索"}
```

提交为 `{"type":"submit","candidate":"flag{...}"}`；停止为 `{"type":"stop","reason":"..."}`。plan 是可选的简短行动说明，不要求内部推理。

## Tool Adapter

使用 Tool(name, parameters, handler, description) 与 ToolRegistry.register()。handler 接收参数和 ToolContext，返回 JSON 可序列化结果。V0.1 参数仅支持有界字符串，工具必须同时出现在任务和领域名单。

工具是可信宿主代码。新增副作用或任意代码工具前须另行实现隔离、审批、取消和恢复，不能沿用当前只读工具的安全结论。
