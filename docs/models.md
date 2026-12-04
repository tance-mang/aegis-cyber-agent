# 模型配置与预算

V0.1.1 的同题比较、DeepSeek/Qwen 独立变量与 response_format/thinking 选项见 [evaluation.md](evaluation.md)。支持标准文本块、单个 JSON 围栏、缺失总 Token 时汇总输入/输出用量；无效响应与失败诊断会进入运行记录。

Mock 是确定性演示策略。OpenAI-compatible 使用 Chat Completions 的 JSON object 响应，参考 [API 文档](https://developers.openai.com/api/reference/resources/chat/subresources/completions/methods/create)。具体供应商兼容性仍需实测。

| 配置 | 来源 |
|---|---|
| Base URL | --base-url 或 AEGIS_BASE_URL，默认 https://api.openai.com/v1 |
| Model | --model 或 AEGIS_MODEL，必须指定 |
| API Key | AEGIS_API_KEY，不接收 CLI 明文密钥参数 |
| 单次请求超时 | --timeout，默认 30 秒，同时受任务剩余时间限制 |
| 输出上限 | --max-output-tokens，默认 1024 |
| Token 参数 | --token-parameter，可选 max_completion_tokens 或 max_tokens |
| 价格上界 | --price-per-million，用户提供每百万 Token 美元价格上界 |

远程地址必须 HTTPS；本机字面量回环地址可用 HTTP 且不强制 Key。禁止地址用户密码、查询参数和重定向，不读取环境代理。任务和脱敏观察会发送至配置的服务。

任务 model_budget 包含 max_calls、max_tokens、可选 max_cost_usd。调用前按请求 UTF-8 字节数、消息余量及最大输出作保守预留，失败请求不退回额度，避免重试绕过预算。这不是精确 tokenizer，也不是供应商账单硬上限保证。

tokens 记录供应商返回用量；缺少 usage 时估算并标记 estimated。budget_tokens 为累计保守预留，通常比实际多。回报超出预留时补记，超过限制则停止后续工具执行。

未知价格显示 cost_usd=null。配置费用上限但缺少价格时阻断运行。价格应覆盖输入/输出中较高费率；不建模折扣、缓存和特殊计费。cost_upper_estimate_usd 包含失败请求预留，仍是估算。真实账单限制还需供应商侧额度。

本次未配置真实模型凭据，未记录商业模型成绩或实际费用。本地协议替身仅验证 HTTP、JSON 行动、工具循环、错误与用量处理。
