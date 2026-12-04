# V0.1.1 同题评测与失败诊断

本轮保留 V0.1 Runtime，增加可保存、可复用的随机题集。每轮四题：Crypto（Base64/Hex）、Web（HTTP 响应中的编码线索）、Forensics（日志证据）、Forensics→Crypto（Base64 包裹 Hex 的双层编码）。这些是受控入门任务，不代表一般 CTF 难度或泛化能力。

## 准备与执行

```bash
python -m pip install -e .
aegis-cyber-agent suite work/eval-suite --rounds 2
aegis-cyber-agent compare work/eval-suite --profiles examples/evaluation/profiles.json
```

题集目录必须新建，不能覆盖已有题集。comparison 输出在 runs 下，题集每个案例的 SHA-256 会校验（文本 CRLF/LF 统一后计算，便于跨系统复跑）；输入内容修改后拒绝继续比较。相同题集可以重复用于不同配置，报告保留 suite_id、案例指纹、模型配置、每道题结果及完整失败记录。

每个模型获得独立工作目录副本。Web 在同一案例比较期间共用同一只读服务，模型看到相同 URL 与页面；跨次评测端口可能变化，但内容指纹保持一致。workspace 仅包含挑战输入；正确答案摘要与任务验证配置保留在其外部，不进入模型上下文。此隔离针对内置工具，不是针对受信任 Python 扩展的宿主进程沙箱。

## 本地配置变量

示例 profiles 不含密钥，分别读取：

| Profile | 必需配置 |
|---|---|
| deepseek | DEEPSEEK_BASE_URL、DEEPSEEK_MODEL、DEEPSEEK_API_KEY |
| qwen | QWEN_BASE_URL、QWEN_MODEL、QWEN_API_KEY |
| 自定义 | 配置 env_prefix，例如 LOCAL_BASE_URL、LOCAL_MODEL、LOCAL_API_KEY |

本机字面量回环模型服务可省略 Key；远程服务必须配置。Qwen 控制台已有的 DASHSCOPE_API_KEY 可以在本机赋给 QWEN_API_KEY，程序不会自动选择或泄露其他账号的凭据。不要把 Key 发到聊天或写入 profiles。

PowerShell（先在本机设置对应 API Key）：

```powershell
$env:DEEPSEEK_BASE_URL = "https://api.deepseek.com"
$env:DEEPSEEK_MODEL = "控制台提供的可用模型 ID"
$env:QWEN_BASE_URL = "控制台提供的 OpenAI 兼容 base_url"
$env:QWEN_MODEL = "控制台提供的可用模型 ID"
aegis-cyber-agent compare work/eval-suite --profiles examples/evaluation/profiles.json
```

DeepSeek 的 JSON 模式使用 response_format=json_object，需明确 JSON 指令；程序已包含该指令。[官方说明](https://api-docs.deepseek.com/guides/json_mode/)

Qwen 接口、地区、工作空间及思考参数会随所选模型变化，请使用控制台实际地址；部分模型不允许关闭思考。profiles.options 可显式设置 thinking=true/false，默认不发送该参数。[兼容接口](https://help.aliyun.com/en/model-studio/qwen-api-via-openai-chat-completions)、[JSON 输出说明](https://help.aliyun.com/en/model-studio/qwen-structured-output)

## 兼容选项与用量

profiles.options 支持 token_parameter、response_format、thinking、timeout、max_output_tokens、price_per_million。默认不猜测供应商价格。DeepSeek/Qwen 示例使用 max_tokens；其他接口可改为 max_completion_tokens。不支持 JSON object 的接口可显式选择 response_format=text，此时仍校验返回的 JSON 行动，不静默放宽执行权限。

接受纯 JSON、单个 JSON 代码围栏或文本块数组。拒绝空内容、未知结构、截断、拒答或不支持的 finish_reason；不保存供应商的 reasoning_content。合法请求的无效 JSON 最多有限次反馈重试。429/5xx 或连接错误最多两次重试，Retry-After 秒数至多等待 30 秒且受任务期限和取消控制。

每个任务的 model_budget/time_limit/max_steps/max_replans 仍是预算来源。默认 max_replans=3，工具参数失败和候选冲突共用该修正预算。比较多模型时费用上限是**逐任务**的，不是整个批次总价；执行前按题数与模型数评估上界。

报告包含成功率、模型调用、工具调用、Token、时间、可用费用、diagnosis_counts。缺失真实用量时标记 estimated；可能计费但无 usage 的失败请求累计 unreported_calls，费用显示未知，不把它当零费用。

## 失败与结果解释

diagnostics 在 Result、报告和 trace 的 diagnostic 事件中记录 step/code/message。类别包含 tool_selection、tool_arguments、tool_execution、repeated_action、domain_routing、evidence_conflict、token_budget、time_budget、execution_budget、policy_block，以及模型响应/鉴权/限流/传输问题。分类依据可观察错误，不推测隐藏推理。成功恢复的任务也保留之前的诊断。

缺配置是 not_run，success_rate=null；它不是模型失败或 0% 成功率。部分任务取消时保留已完成记录，并列出 not_executed_cases。退出码 2 表示有未执行或未解出的任务，评测产物仍保存。

类型显式区分 mock、protocol_stub、real_llm。此字段是操作员声明，不是远程服务身份认证；严禁把协议替身标成真实模型。每个失败案例均保留完整轨迹，不因成功率不好而删除。
